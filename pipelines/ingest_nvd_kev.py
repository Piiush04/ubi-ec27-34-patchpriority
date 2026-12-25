import argparse
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

RESULTS_PER_PAGE = 2000
REQUEST_TIMEOUT = 60
MIN_PUBLIC_API_DELAY = 6.0
NVD_WINDOW_DAYS = 7

MAX_REQUEST_ATTEMPTS = 3
RETRY_BACKOFF_SECONDS = 5
RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}

DEFAULT_OUTPUT_DIR = Path("data/bronze/raw")


def setup_logging():
    log_dir = Path("logs")
    log_dir.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.FileHandler(
                log_dir / "ingestion.log",
                encoding="utf-8",
            ),
            logging.StreamHandler(),
        ],
    )


def _retry_wait_seconds(response: requests.Response | None, attempt: int) -> float:
    if response is not None:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            try:
                parsed = float(retry_after)
                if parsed >= 0:
                    return parsed
            except ValueError:
                pass
    return float(RETRY_BACKOFF_SECONDS * (2 ** attempt ))


def fetch_nvd_cves(
    start_date: datetime,
    end_date: datetime,
    api_key: str | None = None,
    delay: float = MIN_PUBLIC_API_DELAY,
    max_windows: int | None = None,
) -> list[dict]:
    if start_date >= end_date:
        raise ValueError("start_date must be before end_date")

    if delay < 0:
        raise ValueError("delay cannot be negative")

    if not api_key and delay < MIN_PUBLIC_API_DELAY:
        raise ValueError(
            "Without an NVD API key, delay must be at least 6 seconds"
        )

    if max_windows is not None and max_windows <= 0:
        raise ValueError("max_windows must be a positive integer")

    session = requests.Session()

    if api_key:
        session.headers.update({"apiKey": api_key})

    all_cves = []
    current_start = start_date
    last_request_time = None
    windows_fetched = 0

    try:
        while current_start < end_date:
            if max_windows is not None and windows_fetched >= max_windows:
                logging.info(
                    "Reached max_windows=%s; stopping NVD fetch early.",
                    max_windows,
                )
                break

            current_end = min(
                current_start + timedelta(days=NVD_WINDOW_DAYS),
                end_date,
            )
            windows_fetched += 1

            logging.info(
                "Fetching NVD CVEs from %s to %s (window %s)",
                current_start,
                current_end,
                windows_fetched,
            )

            start_index = 0
            total_results = None

            while total_results is None or start_index < total_results:
                params = {
                    "pubStartDate": current_start.isoformat(
                        timespec="milliseconds"
                    ),
                    "pubEndDate": current_end.isoformat(
                        timespec="milliseconds"
                    ),
                    "resultsPerPage": RESULTS_PER_PAGE,
                    "startIndex": start_index,
                }

                data = None

                for attempt in range(MAX_REQUEST_ATTEMPTS):
                    if last_request_time is not None:
                        elapsed = time.monotonic() - last_request_time
                        remaining = delay - elapsed

                        if remaining > 0:
                            time.sleep(remaining)

                    response = None
                    try:
                        response = session.get(
                            NVD_API_URL,
                            params=params,
                            timeout=REQUEST_TIMEOUT,
                        )
                        last_request_time = time.monotonic()

                        response.raise_for_status()
                        data = response.json()
                        break

                    except requests.HTTPError as exc:
                        status_code = (
                            exc.response.status_code
                            if exc.response is not None
                            else None
                        )
                        is_retryable = status_code in RETRYABLE_STATUS_CODES

                        if not is_retryable or attempt == MAX_REQUEST_ATTEMPTS - 1:
                            logging.exception(
                                "NVD HTTP error (%s) at startIndex=%s",
                                status_code,
                                start_index,
                            )
                            raise

                        wait_time = _retry_wait_seconds(exc.response, attempt)
                        logging.warning(
                            "NVD HTTP %s at startIndex=%s. Retrying in %s seconds (%s/%s)",
                            status_code,
                            start_index,
                            wait_time,
                            attempt + 1,
                            MAX_REQUEST_ATTEMPTS,
                        )
                        time.sleep(wait_time)

                    except (
                        requests.Timeout,
                        requests.ConnectionError,
                        requests.exceptions.ChunkedEncodingError,
                    ):
                        last_request_time = time.monotonic()
                        if attempt == MAX_REQUEST_ATTEMPTS - 1:
                            logging.exception(
                                "NVD request failed after all retry attempts"
                            )
                            raise

                        wait_time = _retry_wait_seconds(response, attempt)
                        logging.warning(
                            "NVD request failed. Retrying in %s seconds (%s/%s)",
                            wait_time,
                            attempt + 1,
                            MAX_REQUEST_ATTEMPTS,
                        )
                        time.sleep(wait_time)

                    except requests.RequestException:
                        logging.exception(
                            "NVD API request failed at startIndex=%s",
                            start_index,
                        )
                        raise

                    except ValueError:
                        logging.exception("NVD returned invalid JSON")
                        raise

                if data is None:
                    raise RuntimeError("NVD request ended without response data")

                if total_results is None:
                    total_results = data.get("totalResults", 0)

                vulnerabilities = data.get("vulnerabilities", [])
                all_cves.extend(vulnerabilities)

                logging.info(
                    "Fetched %s records. Total collected: %s/%s",
                    len(vulnerabilities),
                    len(all_cves),
                    total_results,
                )

                if not vulnerabilities:
                    break

                start_index += len(vulnerabilities)

            current_start = current_end + timedelta(milliseconds=1)

    finally:
        session.close()

    logging.info(
        "NVD ingestion completed. Total CVEs fetched: %s",
        len(all_cves),
    )

    return all_cves


def fetch_cisa_kev() -> dict:
    logging.info("Fetching CISA KEV catalog...")

    try:
        response = requests.get(
            CISA_KEV_URL,
            timeout=REQUEST_TIMEOUT,
        )

        response.raise_for_status()
        data = response.json()

    except requests.RequestException:
        logging.exception("CISA KEV API request failed")
        raise

    except ValueError:
        logging.exception("CISA KEV returned invalid JSON")
        raise

    vulnerabilities = data.get("vulnerabilities", [])

    if not isinstance(vulnerabilities, list):
        raise ValueError("Invalid CISA KEV response structure")

    logging.info(
        "CISA KEV ingestion completed. Total records: %s",
        len(vulnerabilities),
    )

    return data


def save_raw_json(
    data: dict | list,
    filename: str,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> Path:
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path = output_dir / filename

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=2,
            ensure_ascii=False,
        )

    logging.info("Raw data saved to %s", output_path)

    return output_path


def main():
    parser = argparse.ArgumentParser(
        description="Ingest NVD CVEs and CISA KEV data"
    )

    parser.add_argument(
        "--years",
        type=int,
        default=2,
        help="Number of years of NVD CVE history to fetch",
    )

    parser.add_argument(
        "--nvd-delay",
        type=float,
        default=6.0,
        help="Delay between NVD API requests in seconds",
    )

    parser.add_argument(
        "--max-windows",
        type=int,
        default=None,
        help="Optional cap on 7-day NVD windows for smoke tests",
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory to store raw JSON files",
    )

    args = parser.parse_args()

    api_key = os.getenv("NVD_API_KEY")

    if args.years <= 0:
        parser.error("--years must be a positive integer")

    if args.nvd_delay < 0:
        parser.error("--nvd-delay cannot be negative")

    if args.max_windows is not None and args.max_windows <= 0:
        parser.error("--max-windows must be a positive integer")

    if not api_key and args.nvd_delay < MIN_PUBLIC_API_DELAY:
        parser.error(
            "Without an NVD API key, --nvd-delay must be at least 6 seconds"
        )

    setup_logging()

    reference_time = datetime.now(timezone.utc)
    start_date = reference_time - timedelta(days=args.years * 365)

    if api_key:
        logging.info("NVD API key detected.")
    else:
        logging.warning(
            "NVD API key not found. Using public API rate limits."
        )

    logging.info("Starting PatchPriority ingestion pipeline")

    nvd_data = fetch_nvd_cves(
        start_date=start_date,
        end_date=reference_time,
        api_key=api_key,
        delay=args.nvd_delay,
        max_windows=args.max_windows,
    )

    kev_data = fetch_cisa_kev()

    save_raw_json(
        nvd_data,
        "nvd_cves.json",
        args.output_dir,
    )

    save_raw_json(
        kev_data,
        "cisa_kev.json",
        args.output_dir,
    )

    logging.info("Ingestion pipeline completed successfully.")


if __name__ == "__main__":
    main()
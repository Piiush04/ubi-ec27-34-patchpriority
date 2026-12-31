# ADR-006: Fetch 2 Years of NVD CVEs in 7-Day Chunks with Rate Limiting and Retries

- **Status:** Accepted
- **Date:** 2026-12-18 (documented 2026-12-30)

## Context
Pulling 2 full years of CVE records from the NVD CVE API 2.0 in a single request is slow, unreliable, and blocked by API limits. Public requests without an API key also require waiting at least 6 seconds between calls (**AC-05**), and long requests can fail midway with timeouts or HTTP `429` / `5xx` errors.

*(Note: NVD supplies the **CVE records** — `176,465` loaded. The `10,000` scanner **findings** are generated separately by `pipelines/synthetic_data.py` and joined to those CVEs and `500` assets.)*

## Options Considered
1. **Single huge 2-year API query:** Fails or times out easily and hits NVD date-range/page limits.
2. **7-day chunked windows + pagination + rate-limit sleep + retries:** Split the 2-year range into 7-day windows, paginate each window with `resultsPerPage=2000`, sleep to keep `>= 6.0s` between calls, and retry temporary failures with backoff.

## Decision
Use **7-day windowed ingestion** in `pipelines/ingest_nvd_kev.py`:
- **`NVD_WINDOW_DAYS = 7`:** Splits the 2-year date range into small, manageable windows (`pubStartDate` / `pubEndDate`).
- **`RESULTS_PER_PAGE = 2000` + `startIndex`:** Paginates cleanly inside each window until all results for that week are fetched.
- **`MIN_PUBLIC_API_DELAY = 6.0` seconds:** Uses `time.monotonic()` to guarantee at least 6 seconds between public API requests when `NVD_API_KEY` is not set (**AC-05**).
- **Safe retries:** Up to `3` attempts (`MAX_REQUEST_ATTEMPTS = 3`) on HTTP `429`, `500`, `502`, `503`, `504`, timeouts, connection drops, and chunked encoding errors, honoring `Retry-After` or exponential backoff (`5s`, `10s`, ...).
- **`max_windows` option:** Lets developers or reviewers fetch a quick small sample without waiting for the entire 2-year run.

## Trade-offs
- **Pros:** Reliable, respects NVD rate limits, survives temporary network/API hiccups, supports partial demo runs (`max_windows`), and successfully loaded **`176,465` CVEs**.
- **Cons:** Full 2-year ingestion takes longer due to the mandatory 6-second public delay, and adds slightly more loop/retry logic than a single request.

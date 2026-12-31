
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.config import settings


class OllamaError(Exception):
    pass


def generate_answer(
    system_prompt: str,
    user_prompt: str,
) -> str:
    url = f"{settings.ollama_base_url.rstrip('/')}/api/chat"

    payload = {
        "model": settings.ollama_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "options": {
    "temperature": 0.0,
    "num_predict": 300,
    "num_ctx": 4096,
},
    }

    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(
            request,
            timeout=settings.ollama_timeout_seconds,
        ) as response:
            result = json.loads(response.read().decode("utf-8"))

    except HTTPError as exc:
        raise OllamaError(
            f"Ollama returned HTTP {exc.code}"
        ) from exc

    except (URLError, TimeoutError, OSError) as exc:
        raise OllamaError(
            "Could not connect to Ollama or the request timed out"
        ) from exc

    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise OllamaError(
            "Ollama returned an invalid response"
        ) from exc

    message = result.get("message")

    if not isinstance(message, dict):
        raise OllamaError("Ollama response has no valid message object")

    content = message.get("content")

    if not isinstance(content, str) or not content.strip():
        raise OllamaError("Ollama returned an empty answer")

    return content.strip()

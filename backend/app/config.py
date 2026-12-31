from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = ""
    jwt_secret: str = ""

    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "qwen2.5:3b"
    ollama_timeout_seconds: int = 90

    rag_min_similarity: float = 0.30

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
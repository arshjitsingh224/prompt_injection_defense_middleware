from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    groq_api_key: str
    mongodb_uri: str
    mongodb_db_name: str = "injection_defense"
    groq_model: str = "llama-3.1-8b-instant"
    judge_confidence_threshold: float = 0.75
    regex_confidence_threshold: float = 0.90

    class Config:
        env_file = ".env"


settings = Settings()

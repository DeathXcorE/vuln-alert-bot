from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    app_host: str = Field(default="127.0.0.1", validation_alias="APP_HOST")
    app_port: int = Field(default=8000, validation_alias="APP_PORT")

    database_url: str = Field(validation_alias="DATABASE_URL")

    nvd_api_key: str | None = Field(default=None, validation_alias="NVD_API_KEY")
    github_token: str | None = Field(default=None, validation_alias="GITHUB_TOKEN")

    telegram_bot_token: str | None = Field(
        default=None,
        validation_alias="TELEGRAM_BOT_TOKEN",
    )

    telegram_chat_id: str | None = Field(
        default=None,
        validation_alias="TELEGRAM_CHAT_ID",
    )

    telegram_chat_ids: str | None = Field(
        default=None,
        validation_alias="TELEGRAM_CHAT_IDS",
    )

    tg_proxy: str | None = Field(default=None, validation_alias="TG_PROXY")

    local_llm_base_url: str = Field(
        default="http://127.0.0.1:11434",
        validation_alias="LOCAL_LLM_BASE_URL",
    )

    local_llm_model: str = Field(
        default="deepseek-r1:8b",
        validation_alias="LOCAL_LLM_MODEL",
    )

    local_llm_api_key: str | None = Field(
        default="local",
        validation_alias="LOCAL_LLM_API_KEY",
    )

    check_interval_hours: int = Field(
        default=2,
        validation_alias="CHECK_INTERVAL_HOURS",
    )

    check_interval_minutes: int | None = Field(
        default=None,
        validation_alias="CHECK_INTERVAL_MINUTES",
    )

    send_all_to_telegram: bool = Field(
        default=True,
        validation_alias="SEND_ALL_TO_TELEGRAM",
    )

    send_updated_to_telegram: bool = Field(
        default=False,
        validation_alias="SEND_UPDATED_TO_TELEGRAM",
    )

    min_cvss_score: float = Field(
        default=8.5,
        validation_alias="MIN_CVSS_SCORE",
    )

    min_telegram_cvss: float = Field(
        default=8.5,
        validation_alias="MIN_TELEGRAM_CVSS",
    )

    @property
    def effective_interval_minutes(self) -> int:
        if self.check_interval_minutes is not None and self.check_interval_minutes > 0:
            return self.check_interval_minutes

        return self.check_interval_hours * 60

    @property
    def effective_interval_hours(self) -> float:
        return self.effective_interval_minutes / 60

    @property
    def effective_telegram_chat_ids(self) -> list[str]:
        """
        Возвращает итоговый список chat_id для отправки Telegram-уведомлений.

        Поддерживает оба варианта:
        - TELEGRAM_CHAT_IDS=111,222,333
        - TELEGRAM_CHAT_ID=111

        Если указаны оба, TELEGRAM_CHAT_ID добавляется как fallback,
        если его ещё нет в TELEGRAM_CHAT_IDS.
        """
        result: list[str] = []

        if self.telegram_chat_ids:
            for item in self.telegram_chat_ids.split(","):
                chat_id = item.strip()
                if chat_id and chat_id not in result:
                    result.append(chat_id)

        if self.telegram_chat_id:
            chat_id = self.telegram_chat_id.strip()
            if chat_id and chat_id not in result:
                result.append(chat_id)

        return result

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )


settings = Settings()

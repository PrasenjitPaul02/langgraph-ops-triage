from langchain_openai import ChatOpenAI, OpenAIEmbeddings

from ops_triage.config import Settings, get_settings


def get_chat_model(settings: Settings | None = None) -> ChatOpenAI:
    cfg = settings or get_settings()
    if not cfg.openai_api_key:
        raise RuntimeError("OPENAI_API_KEY is required for LLM calls.")
    return ChatOpenAI(
        model=cfg.openai_model,
        api_key=cfg.openai_api_key,
        temperature=0,
        timeout=cfg.llm_timeout_seconds,
        max_retries=2,
    )


def get_embeddings(settings: Settings | None = None) -> OpenAIEmbeddings:
    cfg = settings or get_settings()
    if not cfg.openai_api_key:
        raise RuntimeError("OPENAI_API_KEY is required for embedding calls.")
    return OpenAIEmbeddings(
        model=cfg.openai_embedding_model,
        api_key=cfg.openai_api_key,
        timeout=cfg.llm_timeout_seconds,
        max_retries=2,
        # Avoid client-side tiktoken download from openaipublic.blob.core.windows.net.
        check_embedding_ctx_length=False,
    )

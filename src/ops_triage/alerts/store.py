from langchain_qdrant import QdrantVectorStore
from qdrant_client import QdrantClient

from ops_triage.config import Settings, get_settings
from ops_triage.llm import get_embeddings


def get_qdrant_client(settings: Settings | None = None) -> QdrantClient:
    cfg = settings or get_settings()
    return QdrantClient(
        url=cfg.qdrant_url,
        api_key=cfg.qdrant_api_key or None,
        timeout=10,
    )


def qdrant_is_ready(settings: Settings | None = None) -> bool:
    client = get_qdrant_client(settings)
    client.get_collections()
    return True


def search_runbooks(query: str, k: int = 2, settings: Settings | None = None) -> list[str]:
    cfg = settings or get_settings()
    client = get_qdrant_client(cfg)
    if not client.collection_exists(cfg.qdrant_collection):
        return []
    store = QdrantVectorStore(
        client=client,
        collection_name=cfg.qdrant_collection,
        embedding=get_embeddings(cfg),
    )
    return [doc.page_content for doc in store.similarity_search(query, k=k)]

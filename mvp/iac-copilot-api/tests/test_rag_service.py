from services.rag_service import RAGService


def test_service_initializes_without_model_credentials(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    service = RAGService(vector_store=object())

    assert service.vector_store is not None

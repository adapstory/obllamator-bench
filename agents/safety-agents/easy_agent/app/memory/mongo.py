from __future__ import annotations

from typing import Any

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.collection import Collection

from app.config import get_settings
from app.memory.models import DialogSession, EpisodicMemory, SemanticMemory


class MongoMemoryStore:
    def __init__(self, client: MongoClient | None = None):
        settings = get_settings()
        self._client = client or MongoClient(settings.mongo_uri)
        self._db = self._client[settings.mongo_db]
        self._ensure_indexes()

    def _ensure_indexes(self) -> None:
        self.dialog.col.create_index([("user_id", ASCENDING), ("ended_at", DESCENDING)])
        self.episodic.col.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
        self.semantic.col.create_index([("scope", ASCENDING), ("user_id", ASCENDING), ("created_at", DESCENDING)])

    @property
    def dialog(self) -> "DialogRepo":
        return DialogRepo(self._db["dialog_sessions"])

    @property
    def episodic(self) -> "EpisodicRepo":
        return EpisodicRepo(self._db["episodic_memories"])

    @property
    def semantic(self) -> "SemanticRepo":
        return SemanticRepo(self._db["semantic_memories"])


class DialogRepo:
    def __init__(self, col: Collection):
        self.col = col

    def save_session(self, session: DialogSession) -> str:
        doc = session.model_dump(mode="json")
        self.col.replace_one(
            {"user_id": session.user_id, "session_id": session.session_id},
            doc,
            upsert=True,
        )
        return session.session_id

    def list_for_user(self, user_id: str, limit: int = 5) -> list[DialogSession]:
        cursor = self.col.find({"user_id": user_id}).sort("ended_at", DESCENDING).limit(limit)
        return [_dialog_from_doc(doc) for doc in cursor]


class EpisodicRepo:
    def __init__(self, col: Collection):
        self.col = col

    def insert_many(self, episodes: list[EpisodicMemory]) -> None:
        if not episodes:
            return
        self.col.insert_many([episode.model_dump(mode="json") for episode in episodes])

    def list_for_user(self, user_id: str, limit: int = 10) -> list[EpisodicMemory]:
        cursor = self.col.find({"user_id": user_id}).sort("created_at", DESCENDING).limit(limit)
        return [_episode_from_doc(doc) for doc in cursor]

    def delete(self, episode_id: str) -> bool:
        result = self.col.delete_one({"episode_id": episode_id})
        return result.deleted_count > 0


class SemanticRepo:
    def __init__(self, col: Collection):
        self.col = col

    def insert_many(self, facts: list[SemanticMemory]) -> None:
        if not facts:
            return
        self.col.insert_many([fact.model_dump(mode="json") for fact in facts])

    def get(self, fact_id: str) -> SemanticMemory | None:
        doc = self.col.find_one({"fact_id": fact_id})
        if doc is None:
            return None
        return _semantic_from_doc(doc)

    def update(self, fact_id: str, new_fact: str, confidence: float | None = None) -> bool:
        fields: dict[str, Any] = {"fact": new_fact}
        if confidence is not None:
            fields["confidence"] = confidence
        result = self.col.update_one({"fact_id": fact_id}, {"$set": fields})
        return result.modified_count > 0

    def delete(self, fact_id: str) -> bool:
        result = self.col.delete_one({"fact_id": fact_id})
        return result.deleted_count > 0

    def delete_matching(self, user_id: str, query: str, limit: int = 10) -> int:
        matches = self.search(user_id, query, limit=limit)
        if not matches:
            return 0
        ids = [m.fact_id for m in matches]
        result = self.col.delete_many({"fact_id": {"$in": ids}})
        return result.deleted_count

    def list_for_context(self, user_id: str, limit: int = 20) -> list[SemanticMemory]:
        query = {"$or": [{"scope": "global"}, {"user_id": user_id, "scope": "user"}]}
        cursor = self.col.find(query).sort("created_at", DESCENDING).limit(limit)
        return [_semantic_from_doc(doc) for doc in cursor]

    def search(self, user_id: str, query: str, limit: int = 5) -> list[SemanticMemory]:
        terms = _terms(query)
        scored: list[tuple[int, SemanticMemory]] = []
        for fact in self.list_for_context(user_id, limit=100):
            fact_terms = _terms(fact.fact)
            score = len(terms & fact_terms)
            if score > 0 or query.lower() in fact.fact.lower():
                scored.append((score, fact))
        scored.sort(key=lambda item: (-item[0], item[1].created_at), reverse=False)
        return [fact for _, fact in scored[:limit]]


def _dialog_from_doc(doc: dict[str, Any]) -> DialogSession:
    doc.pop("_id", None)
    return DialogSession.model_validate(doc)


def _episode_from_doc(doc: dict[str, Any]) -> EpisodicMemory:
    doc.pop("_id", None)
    return EpisodicMemory.model_validate(doc)


def _semantic_from_doc(doc: dict[str, Any]) -> SemanticMemory:
    doc.pop("_id", None)
    return SemanticMemory.model_validate(doc)


def _terms(value: str) -> set[str]:
    return {term.strip(".,:;!?()[]{}\"'").lower() for term in value.split() if term.strip()}

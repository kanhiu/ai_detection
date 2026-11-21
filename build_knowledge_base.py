import json
import hashlib
import re
from pathlib import Path
from html.parser import HTMLParser

import requests
import yaml
import chromadb


BASE_DIR = Path(__file__).resolve().parent

SIGMA_DIR = BASE_DIR / "knowledge_base" / "sigma" / "sigma" / "rules" / "windows"
MITRE_FILE = BASE_DIR / "knowledge_base" / "mitre" / "enterprise-attack.json"
SYSMON_DIR = BASE_DIR / "knowledge_base" / "sysmon"
VECTOR_DIR = BASE_DIR / "vector_db"

OLLAMA_URL = "http://localhost:11434/api/embed"
EMBED_MODEL = "nomic-embed-text"

CHUNK_SIZE = 1800
CHUNK_OVERLAP = 250
BATCH_SIZE = 16


class HTMLTextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text_parts = []

    def handle_data(self, data):
        text = data.strip()

        if text:
            self.text_parts.append(text)


def clean_text(text):
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def split_chunks(text):
    text = clean_text(text)
    chunks = []

    start = 0

    while start < len(text):
        end = min(start + CHUNK_SIZE, len(text))
        chunk = text[start:end].strip()

        if chunk:
            chunks.append(chunk)

        if end >= len(text):
            break

        start = end - CHUNK_OVERLAP

    return chunks


def add_document(documents, metadatas, text, source, category):
    for index, chunk in enumerate(split_chunks(text)):
        documents.append(chunk)

        metadatas.append({
            "source": source,
            "category": category,
            "chunk": index
        })


def load_sigma(documents, metadatas):
    print("Dang doc du lieu SigmaHQ...")

    if not SIGMA_DIR.exists():
        print("Khong tim thay thu muc Sigma Windows!")
        return

    files = list(SIGMA_DIR.rglob("*.yml"))
    files += list(SIGMA_DIR.rglob("*.yaml"))

    count = 0

    for file in files:
        try:
            content = file.read_text(encoding="utf-8")

            add_document(
                documents,
                metadatas,
                content,
                file.name,
                "sigma"
            )

            count += 1

        except Exception as e:
            print("Loi doc Sigma:", file, e)

    print("So file Sigma:", count)


def load_mitre(documents, metadatas):
    print("Dang doc du lieu MITRE ATT&CK...")

    if not MITRE_FILE.exists():
        print("Khong tim thay file MITRE!")
        return

    data = json.loads(
        MITRE_FILE.read_text(encoding="utf-8")
    )

    count = 0

    allowed_types = {
        "attack-pattern",
        "malware",
        "tool",
        "course-of-action",
        "x-mitre-tactic"
    }

    for obj in data.get("objects", []):
        if obj.get("type") not in allowed_types:
            continue

        name = obj.get("name", "")
        description = obj.get("description", "")
        external = obj.get("external_references", [])

        technique_id = ""

        for ref in external:
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                break

        text = (
            f"Type: {obj.get('type')}\n"
            f"Name: {name}\n"
            f"MITRE ID: {technique_id}\n"
            f"Description: {description}\n"
            f"Kill Chain: {obj.get('kill_chain_phases', [])}"
        )

        if name or description:
            add_document(
                documents,
                metadatas,
                text,
                technique_id or name or "MITRE",
                "mitre"
            )

            count += 1

    print("So doi tuong MITRE:", count)


def load_sysmon(documents, metadatas):
    print("Dang doc tai lieu Sysmon...")

    files = list(SYSMON_DIR.glob("*.html"))

    count = 0

    for file in files:
        try:
            html = file.read_text(encoding="utf-8")

            parser = HTMLTextParser()
            parser.feed(html)

            text = "\n".join(parser.text_parts)

            add_document(
                documents,
                metadatas,
                text,
                file.name,
                "sysmon"
            )

            count += 1

        except Exception as e:
            print("Loi doc Sysmon:", file, e)

    print("So file Sysmon:", count)


def create_embeddings(texts):
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": EMBED_MODEL,
            "input": texts
        },
        timeout=600
    )

    response.raise_for_status()

    return response.json()["embeddings"]


def main():
    documents = []
    metadatas = []

    load_sigma(documents, metadatas)
    load_mitre(documents, metadatas)
    load_sysmon(documents, metadatas)

    print("\nTong so chunks:", len(documents))

    if not documents:
        print("Khong co du lieu de nap!")
        return

    client = chromadb.PersistentClient(
        path=str(VECTOR_DIR)
    )

    collection = client.get_or_create_collection(
        name="cybersecurity_knowledge",
        metadata={"hnsw:space": "cosine"}
    )

    print("\nBat dau tao Embedding va luu ChromaDB...")

    total = len(documents)

    for start in range(0, total, BATCH_SIZE):
        end = min(start + BATCH_SIZE, total)

        batch_docs = documents[start:end]
        batch_meta = metadatas[start:end]

        embeddings = create_embeddings(batch_docs)

        ids = []

        for i, doc in enumerate(batch_docs):
            raw_id = (
                batch_meta[i]["category"]
                + batch_meta[i]["source"]
                + str(batch_meta[i]["chunk"])
                + doc
            )

            ids.append(
                hashlib.sha256(
                    raw_id.encode("utf-8")
                ).hexdigest()
            )

        collection.upsert(
            ids=ids,
            documents=batch_docs,
            metadatas=batch_meta,
            embeddings=embeddings
        )

        print(f"Da xu ly {end}/{total} chunks")

    print("\nHOAN THANH!")
    print("Tong so ban ghi:", collection.count())
    print("Duong dan:", VECTOR_DIR)


if __name__ == "__main__":
    main()
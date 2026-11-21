import chromadb
import requests
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

VECTOR_DIR = BASE_DIR / "vector_db"

OLLAMA_URL = "http://localhost:11434/api/embed"

EMBED_MODEL = "nomic-embed-text"

COLLECTION_NAME = "cybersecurity_knowledge"


def create_embedding(text):
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": EMBED_MODEL,
            "input": text
        },
        timeout=600
    )

    response.raise_for_status()

    return response.json()["embeddings"][0]


def retrieve_knowledge(query, top_k=2):
    client = chromadb.PersistentClient(
        path=str(VECTOR_DIR)
    )

    collection = client.get_collection(
        COLLECTION_NAME
    )

    query_embedding = create_embedding(query)

    categories = ["sigma", "mitre", "sysmon"]

    all_results = []

    for category in categories:
        results = collection.query(
            query_embeddings=[query_embedding],
            n_results=top_k,
            where={"category": category},
            include=[
                "documents",
                "metadatas",
                "distances"
            ]
        )

        for i in range(len(results["documents"][0])):
            all_results.append({
                "category": category,
                "document": results["documents"][0][i],
                "metadata": results["metadatas"][0][i],
                "distance": results["distances"][0][i]
            })

    print("\n========== KET QUA TRUY XUAT RAG ==========")

    for i, result in enumerate(all_results):
        print(f"\n--- Ket qua {i + 1} ---")
        print("Nguon:", result["category"])
        print("Tai lieu:", result["metadata"]["source"])
        print("Khoang cach:", round(result["distance"], 4))
        print("Noi dung:")
        print(result["document"][:1000])

    print("\nTong so ket qua:", len(all_results))

    return all_results


if __name__ == "__main__":
    attack_description = input(
        "Nhap mo ta hanh vi tan cong: "
    )

    if attack_description.strip():
        retrieve_knowledge(
            attack_description,
            top_k=2
        )
    else:
        print("Vui long nhap mo ta hanh vi tan cong!")

import csv
import re
import pickle
import os
from collections import Counter, defaultdict


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def tokenize(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def train_naive_bayes(dataset_path):

    documents = []
    vocabulary = set()

    with open(
        dataset_path,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("Dataset is empty or missing headers.")

        # Normalize CSV headers
        reader.fieldnames = [
            name.strip().lower()
            for name in reader.fieldnames
        ]

        print("Dataset columns:", reader.fieldnames)

        if "url" in reader.fieldnames:
            text_column = "url"
        elif "message" in reader.fieldnames:
            text_column = "message"
        else:
            raise ValueError(
                "Dataset must contain 'url' or 'message' column."
            )

        if "label" not in reader.fieldnames:
            raise ValueError("Dataset must contain a 'label' column.")

        for row in reader:

            text = row[text_column].strip()
            label = int(row["label"])

            if label not in (0, 1):
                raise ValueError("Labels must be 0 or 1.")

            words = tokenize(text)

            documents.append((words, label))
            vocabulary.update(words)

    if not documents:
        raise ValueError("No training records found.")

    class_document_count = Counter()
    word_counts = defaultdict(Counter)
    total_words = Counter()

    for words, label in documents:

        class_document_count[label] += 1

        for word in words:
            word_counts[label][word] += 1
            total_words[label] += 1

    model = {
        "vocabulary": vocabulary,
        "class_document_count": dict(class_document_count),
        "word_counts": {
            label: dict(counts)
            for label, counts in word_counts.items()
        },
        "total_words": dict(total_words),
        "total_documents": len(documents),
        "alpha": 1.0
    }

    return model


def save_model(model, filename):

    model_path = os.path.join(BASE_DIR, filename)

    with open(model_path, "wb") as file:
        pickle.dump(model, file)

    print("Model saved:", filename)


# Train URL model
print("\nTraining URL Phishing Model...")

url_model = train_naive_bayes(
    os.path.join(BASE_DIR, "url_dataset.csv")
)

save_model(url_model, "url_model.pkl")


# Train Message model
print("\nTraining Message Scam Model...")

message_model = train_naive_bayes(
    os.path.join(BASE_DIR, "message_dataset.csv")
)

save_model(message_model, "message_model.pkl")


print("\n--------------------------------")
print("PHISHGUARD ML TRAINING COMPLETE")
print("--------------------------------")

print("URL training samples:", url_model["total_documents"])
print("Message training samples:", message_model["total_documents"])
print("URL vocabulary:", len(url_model["vocabulary"]))
print("Message vocabulary:", len(message_model["vocabulary"]))

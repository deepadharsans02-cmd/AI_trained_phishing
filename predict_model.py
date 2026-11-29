
import os
import re
import math
import pickle


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def tokenize(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def load_model(filename):

    model_path = os.path.join(BASE_DIR, filename)

    with open(model_path, "rb") as file:
        return pickle.load(file)


def predict(text, model):

    words = tokenize(text)

    vocabulary = model["vocabulary"]
    class_counts = model["class_document_count"]
    word_counts = model["word_counts"]
    total_words = model["total_words"]

    alpha = model["alpha"]
    total_documents = model["total_documents"]

    scores = {}

    # Calculate probability for each class
    for label in (0, 1):

        class_documents = class_counts.get(label, 0)

        if class_documents == 0:
            scores[label] = float("-inf")
            continue

        # Prior probability
        score = math.log(class_documents / total_documents)

        # Word probability with Laplace smoothing
        denominator = total_words.get(label, 0) + (
            alpha * len(vocabulary)
        )

        for word in words:

            count = word_counts.get(label, {}).get(word, 0)

            probability = (count + alpha) / denominator

            score += math.log(probability)

        scores[label] = score

    # Convert log scores into normalized probabilities
    max_score = max(scores.values())

    probabilities = {
        label: math.exp(score - max_score)
        for label, score in scores.items()
    }

    total = sum(probabilities.values())

    probabilities = {
        label: value / total
        for label, value in probabilities.items()
    }

    predicted_label = max(
        probabilities,
        key=probabilities.get
    )

    return predicted_label, probabilities


# Load both trained models
url_model = load_model("url_model.pkl")
message_model = load_model("message_model.pkl")


print("\n================================")
print("     PHISHGUARD ML PREDICTION")
print("================================")

while True:

    print("\n1. URL Prediction")
    print("2. Message Prediction")
    print("3. Exit")

    choice = input("\nEnter your choice: ").strip()

    if choice == "3":
        print("\nPrediction testing completed!")
        break

    elif choice == "1":

        text = input("\nEnter URL: ").strip()

        if not text:
            print("Please enter a URL.")
            continue

        label, probabilities = predict(text, url_model)

    elif choice == "2":

        text = input("\nEnter Message: ").strip()

        if not text:
            print("Please enter a message.")
            continue

        label, probabilities = predict(text, message_model)

    else:

        print("Invalid choice. Try again.")
        continue

    print("\n--------- PREDICTION RESULT ---------")

    if label == 1:
        print("Prediction: PHISHING / SCAM")
    else:
        print("Prediction: LEGITIMATE / NORMAL")

    print(
        "Normal probability:",
        round(probabilities[0] * 100, 2), "%"
    )

    print(
        "Phishing probability:",
        round(probabilities[1] * 100, 2), "%"
    )

    print("-------------------------------------")

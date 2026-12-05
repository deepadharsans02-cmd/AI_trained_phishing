
import os
import re
import math
import pickle


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Models are loaded only when required
url_model = None
message_model = None


def tokenize(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def load_model(filename):

    model_path = os.path.join(BASE_DIR, filename)

    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"Model file not found: {filename}. "
            "Please train the model first."
        )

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

    for label in (0, 1):

        class_documents = class_counts.get(label, 0)

        if class_documents == 0:
            scores[label] = float("-inf")
            continue

        score = math.log(class_documents / total_documents)

        denominator = total_words.get(label, 0) + (
            alpha * len(vocabulary)
        )

        for word in words:

            count = word_counts.get(label, {}).get(word, 0)

            probability = (count + alpha) / denominator

            score += math.log(probability)

        scores[label] = score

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


# URL MODEL PREDICTION

def predict_url(text):

    global url_model

    if url_model is None:
        url_model = load_model("url_model.pkl")

    return predict(text, url_model)


# MESSAGE MODEL PREDICTION

def predict_message(text):

    global message_model

    if message_model is None:
        message_model = load_model("message_model.pkl")

    return predict(text, message_model)


# STANDALONE TESTING

def main():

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

            label, probabilities = predict_url(text)

        elif choice == "2":

            text = input("\nEnter Message: ").strip()

            if not text:
                print("Please enter a message.")
                continue

            label, probabilities = predict_message(text)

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


if __name__ == "__main__":
    main()

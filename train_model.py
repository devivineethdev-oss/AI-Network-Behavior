import json

from app.services.ai_engine import train_model


def main():
    report = train_model()
    print("Training complete.")
    print(json.dumps(report["ai_model"], indent=2))


if __name__ == "__main__":
    main()

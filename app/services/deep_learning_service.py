from importlib.util import find_spec


def deep_learning_status() -> dict:
    tensorflow_available = find_spec("tensorflow") is not None
    pytorch_available = find_spec("torch") is not None
    return {
        "models": [
            {"name": "LSTM", "use_case": "Sequence-based temporal anomaly detection"},
            {"name": "CNN for network flow", "use_case": "Local traffic-pattern extraction over flow windows"},
        ],
        "tensorflow_available": tensorflow_available,
        "pytorch_available": pytorch_available,
        "ready": tensorflow_available or pytorch_available,
        "note": "Classical ML is active by default; deep learning modules can be enabled when TensorFlow or PyTorch is installed.",
    }

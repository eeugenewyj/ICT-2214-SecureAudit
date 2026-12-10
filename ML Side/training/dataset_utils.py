"""Validation shared by dataset generation and model evaluation."""
import hashlib
import re


def code_fingerprint(code):
    normalized = re.sub(r"\s+", " ", code).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def sample_group(sample):
    return sample.get("template_id") or code_fingerprint(sample["code"])


def validate_dataset(dataset):
    """Reject duplicate snippets and template leakage before training."""
    seen_codes = {}
    split_groups = {}
    for split in ("train", "test"):
        samples = dataset[split]
        if not samples or {sample["label"] for sample in samples} != {0, 1}:
            raise ValueError(f"{split} must contain both safe and vulnerable samples")
        split_groups[split] = set()
        for sample in samples:
            fingerprint = code_fingerprint(sample["code"])
            if fingerprint in seen_codes:
                raise ValueError(f"Duplicate code in {seen_codes[fingerprint]} and {split}; regenerate the dataset")
            seen_codes[fingerprint] = split
            split_groups[split].add(sample_group(sample))
    if split_groups["train"] & split_groups["test"]:
        raise ValueError("A template appears in both train and test splits")

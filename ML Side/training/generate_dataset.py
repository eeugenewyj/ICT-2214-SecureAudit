"""Build reproducible, disjoint splits from existing PHP examples.

Examples are data, not executable Python. Repeating a small set of examples
does not add training evidence, so the output contains each snippet once.
"""
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.pattern_registry import PATTERNS
from training.dataset_utils import code_fingerprint, sample_group, validate_dataset


class VulnerableCodeGenerator:
    def __init__(self, templates_path=None):
        self.patterns = PATTERNS
        self.templates_path = Path(templates_path) if templates_path else Path(__file__).resolve().parents[1] / "data" / "vulnerability_dataset.json"

    def generate_dataset(self, num_samples=None, train_ratio=0.8, random_state=42, templates=None):
        if not 0 < train_ratio < 1:
            raise ValueError("train_ratio must be between 0 and 1")
        source = {}
        if templates is None:
            source = json.loads(self.templates_path.read_text(encoding="utf-8"))
            templates = source['train'] + source['test'] if isinstance(source, dict) else source
        unique = {}
        for template in templates:
            fingerprint = code_fingerprint(template["code"])
            if fingerprint in unique and unique[fingerprint]["label"] != template["label"]:
                raise ValueError("The same snippet has conflicting labels")
            unique.setdefault(fingerprint, dict(template, template_id=sample_group(template)))
        samples = list(unique.values())
        if num_samples is not None and num_samples < len(samples):
            raise ValueError(f"Use all {len(samples)} unique templates; add examples to grow the dataset")

        grouped = defaultdict(list)
        for sample in samples:
            grouped[sample_group(sample)].append(sample)
        group_ids = sorted(grouped)
        labels = []
        for group in group_ids:
            group_labels = {sample["label"] for sample in grouped[group]}
            if len(group_labels) != 1:
                raise ValueError(f"Conflicting labels in template {group}")
            labels.append(group_labels.pop())
        train_groups, test_groups = train_test_split(
            group_ids, train_size=train_ratio, stratify=labels, random_state=random_state
        )
        train = [dict(sample) for group in train_groups for sample in grouped[group]]
        test = [dict(sample) for group in test_groups for sample in grouped[group]]
        dataset = {
            "metadata": {
                "total_samples": len(samples),
                "unique_samples": len(samples),
                "train_samples": len(train),
                "test_samples": len(test),
                "num_patterns": len(self.patterns),
                "random_state": random_state,
                "split_strategy": "stratified_by_template",
                "excluded_fixture_categories": source.get('metadata', {}).get('excluded_fixture_categories', []) if isinstance(source, dict) else [],
                "vulnerability_types": sorted({p.vuln_type for p in self.patterns}),
            },
            "train": train,
            "test": test,
        }
        validate_dataset(dataset)
        return dataset


def main():
    dataset = VulnerableCodeGenerator().generate_dataset()
    output = Path(__file__).resolve().parents[1] / "data" / "vulnerability_dataset.json"
    output.write_text(json.dumps(dataset, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {dataset['metadata']['unique_samples']} unique samples to {output}")
    print(f"Train: {len(dataset['train'])}; test: {len(dataset['test'])}; no template overlap")


if __name__ == "__main__":
    main()

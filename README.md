# ICT-2214-SecureAudit


### **To use HTML Crawler**:
1. Ensure that website is up and running
2. Go into folder with scanner_gui and run "python3 scanner_gui.py"
3. Input full link into "Target Input" (for example; https://local.test.com) and then click analyze
4. Output should be shown in the 3 boxes
5. Click "Export Report" to export into a readable json file, "Clear" to clear output and reanalyze


### **To use ML PHP Scanner**:

From `ML Side`, install `requirements.txt`, then run `python run.py` and open
`http://localhost:5001`. The bundled pickle requires scikit-learn 1.7.2.

To rebuild the dataset and model, run these commands from the repository root:

```powershell
python "ML Side/training/generate_dataset.py"
python "ML Side/training/train_model.py"
python -B -m unittest discover -s tests -v
```

The generator deduplicates the existing examples, splits by template with a fixed
seed, and never pads the dataset with repeated snippets. Add new, independently
reviewed examples to the dataset before regenerating to expand it. Training
rejects overlap, keeps templates within one CV fold, and fits scaling per fold.
The saved model includes CV/test metrics and hashes of the dataset and training
sources; regression checks detect stale artifacts.

The bundled data contains 56 unique examples (44 train / 12 test). Eight runnable
remote-shell fixtures were removed because Windows Defender quarantined them;
their detection rules remain. This small synthetic dataset does not establish
real-world detection accuracy. Model-only findings request manual review and
prevent the UI from declaring the submission safe.

Crawler reports distinguish `completed`, `partial`, and `failed` scans. Only
successfully analyzed HTML pages count toward `pages_scanned`; request failures
and skipped content are included in the report. CLI exit code 3 indicates an
incomplete scan. Install `requests` and `beautifulsoup4` for the crawler checks.

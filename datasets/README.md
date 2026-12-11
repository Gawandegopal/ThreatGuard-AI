# Datasets

`sample_urls.csv` is a **small, hand-built smoke-test sample** (20 benign-pattern,
20 phishing-pattern URLs) so `python main.py train` runs out of the box.
It is **not** a benchmark dataset — do not quote its metrics as real-world accuracy.

For serious evaluation, replace/supplement it with a properly licensed,
labelled dataset (format: header `url,label` with `1=phishing, 0=benign`),
keep the held-out test split intact, and re-run training. The trainer refuses
datasets with <20 rows or a single class.

# Rule Engine

A rule-based security detection engine that processes normalized system logs, extracts indicators of compromise (IOCs), and generates behavioral features for security analysis and machine learning.

## Project Structure

- `main.py` – Executes the feature generation pipeline
- `rule_engine.py` – Log normalization, IOC extraction, and rule logic
- `data/Normalized_Security_Logs.csv` – Input dataset
- `data/Final_Featured_Logs.csv` – Feature-enriched output dataset
- `Preprocessing.ipynb` – Dataset preparation and normalization (optional)

## How to Run

```bash
pip install -r requirements.txt
python main.py

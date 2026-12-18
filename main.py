
import pandas as pd

file_path = "data/patients.parquet"

df = pd.read_parquet(file_path)

print(df.head())
print("\nDataset shape:", df.shape)
print("\nColumns:", df.columns.tolist())

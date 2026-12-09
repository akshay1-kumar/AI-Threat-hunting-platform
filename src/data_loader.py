
import pandas as pd


def load_csv(file):
    """
    Load a cybersecurity CSV dataset.

    Parameters:
        file: CSV file path or uploaded file object.

    Returns:
        pandas DataFrame
    """

    try:
        df = pd.read_csv(file, low_memory=False)

        if df.empty:
            raise ValueError("The uploaded CSV file is empty.")

        if len(df.columns) < 2:
            raise ValueError(
                "The dataset must contain at least two columns."
            )


        df.columns = df.columns.astype(str).str.strip()

        
        df = df.dropna(how="all")
        df = df.dropna(axis=1, how="all")

        
        if df.columns.duplicated().any():
            raise ValueError("The dataset contains duplicate column names.")

        if df.empty or len(df.columns) < 2:
            raise ValueError("No usable data remains after cleaning.")

        return df

    except pd.errors.EmptyDataError as error:
        raise ValueError("The uploaded file contains no data.") from error

    except UnicodeDecodeError as error:
        raise ValueError(
            "Unable to read the CSV encoding. Please upload a UTF-8 CSV."
        ) from error

    except pd.errors.ParserError as error:
        raise ValueError("The CSV file format is invalid.") from error

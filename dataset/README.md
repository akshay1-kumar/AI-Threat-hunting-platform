# Dataset setup and attribution

The app analyzes CSV files uploaded by the user. These instructions select one representative CSV from each supported benchmark family. Download benchmark data from the official provider and keep it local; the root `.gitignore` excludes all benchmark CSVs.

## CIC-IDS2017

- Representative file: `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
- Official page and download: [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- Label field: `Label`; the project maps only its explicit benign/attack allow-list. Unknown labels remain unmapped.
- Attribution: I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018. Cite the dataset paper as required by the provider.
- Place the downloaded CSV in `dataset/CIC-IDS2017/` before running local experiments that use this file.

The official page makes the dataset available to researchers and requests citation. This repository does not mirror the full CIC-IDS2017 CSV because its page does not state the same broad redistribution permission as the CIC-IDS2018 page.

## CSE-CIC-IDS2018

- Representative file: `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`
- Official page and download instructions: [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), [AWS Open Data Registry entry](https://registry.opendata.aws/cse-cic-ids2018/); the provider distributes the files from `s3://cse-cic-ids2018/` in `ca-central-1`.
- Label field: `Label`; the project maps only its explicit benign/attack allow-list. Unknown labels remain unmapped.
- Download the representative flow CSV to `dataset/CIC-IDS2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`. The full file is large and is not included in this repository.
- To download this one file with the AWS CLI, use:

  ```powershell
  aws s3 cp "s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv" "dataset/CIC-IDS2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv" --no-sign-request --region ca-central-1
  ```

- Generate the local, stratified 100k-row evaluator sample with `python -m research.create_ids2018_sample`. It writes `dataset/CIC-IDS2018/sample/Wednesday-14-02_sample_100k.csv`, which is ignored by Git.
- Attribution: CSE-CIC-IDS2018, accessed November 24, 2026, from the [AWS Open Data Registry](https://registry.opendata.aws/cse-cic-ids2018/). Also cite I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.

The provider permits redistribution and mirroring when each use or redistribution includes dataset attribution and a link to the AWS dataset page. This project does not redistribute the full file or generated sample; it links to the provider and includes the required citation here.

## UNSW-NB15

- Representative file: `UNSW_NB15_training-set.csv`
- Official page and downloads: [UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- Label fields: `label` and `attack_cat`; the evaluator cross-checks the binary label against the recognized attack categories.
- Place the official training CSV in `dataset/UNSW-NB15/` for `tests.test_unsw_evaluator`.
- The provider grants free use for academic research and requires citations. Follow the current terms and cite the papers listed on the official page. The data files are not redistributed in this repository.

## Included demo data

`dataset/sample/test_network_traffic.csv` is a tiny synthetic fixture for checking the upload flow. Its IP addresses and event labels are illustrative and are not live telemetry. It is not a sample extracted from any benchmark dataset.

The generated CIC-IDS2018 100k CSV is benchmark data, not synthetic data. It is created locally from the official source file. Results produced from it are dataset analysis and should not be described as live worldwide attacks.

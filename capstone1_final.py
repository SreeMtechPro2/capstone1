## final _renomalization
import csv
import requests
import json
import pandas as pd
import time
import numpy as np

NVD_API_KEY = "8c7143c4-023c-4103-b607-7bc4588a84be" # Replace with your NVD API key
start_time = time.time()  
print("start time", start_time)

# CVSS v4.0 metric weight mappings
CVSS4_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "P": 0.62, "A": 0.27},
    "V": {"H": 0.56, "L": 0.22},
    "S": {"U": 6.42, "C": 7.52}
}

# ----------------- Normalization Helper -----------------
def normalize(value, min_val, max_val):
    """Normalize values to range [0, 1]."""
    try:
        if value is None or value == "":
            return 0.0
        return max(0.0, min(1.0, (float(value) - min_val) / (max_val - min_val)))
    except Exception:
        return 0.0

# ----------------- CVSS Calculation -----------------
def calculate_cvss4_exploit_impact(vector_string):
    try:
        metrics = {kv.split(":")[0]: kv.split(":")[1] for kv in vector_string.replace("CVSS:4.0/", "").split("/")}
        av = CVSS4_WEIGHTS["AV"].get(metrics.get("AV", ""), 0)
        ac = CVSS4_WEIGHTS["AC"].get(metrics.get("AC", ""), 0)
        pr = CVSS4_WEIGHTS["PR"].get(metrics.get("PR", ""), 0)
        ui = CVSS4_WEIGHTS["UI"].get(metrics.get("UI", ""), 0)
        v = CVSS4_WEIGHTS["V"].get(metrics.get("V", "L"), 0.22)
        s = CVSS4_WEIGHTS["S"].get(metrics.get("S", "U"), 6.42)

        exploitability = round(8.22 * av * ac * pr * ui, 1)
        impact = round(v * s, 1)
        return exploitability, impact
    except Exception as e:
        print(f"[Vector Parse Error] {e}")
        return None, None

# ----------------- Load KEV -----------------
def load_cisa_kev():
    kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    response = requests.get(kev_url)
    if response.status_code == 200:
        kev_data = response.json()
        return {item['cveID'] for item in kev_data['vulnerabilities']}
    return set()

# ----------------- EPSS API -----------------
def get_epss_score(cve_id):
    epss_url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
    response = requests.get(epss_url)
    if response.status_code == 200:
        data = response.json()
        if data["data"]:
            epss = data["data"][0]
            return epss.get("epss", ""), epss.get("percentile", "")
    return "", ""

# ----------------- NVD API -----------------
def get_nvd_details(cve_id):
    nvd_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    headers = {"apiKey": NVD_API_KEY}
    try:
        response = requests.get(nvd_url, headers=headers, timeout=10)
        if response.status_code == 404:
            print(f"[Warning] CVE {cve_id} not found in NVD API.")
            return {}
        response.raise_for_status()
        data = response.json()
    except requests.exceptions.RequestException as e:
        print(f"[NVD API Error] {e}")
        return {}

    metrics = data['vulnerabilities'][0]['cve'].get('metrics', {})
    cvss_result = {
        "cvss_score": "",
        "cvss_severity": "",
        "vector_string": "",
        "exploitability_score": "",
        "impact_score": ""
    }

    if 'cvssMetricV40' in metrics:
        cvss = metrics['cvssMetricV40'][0]
        cvss_data = cvss['cvssData']
        exploitability, impact = calculate_cvss4_exploit_impact(cvss_data['vectorString'])
        cvss_result.update({
            "cvss_score": float(cvss_data['baseScore']),
            "cvss_severity": cvss_data.get('baseSeverity', 'UNKNOWN'),
            "vector_string": cvss_data['vectorString'],
            "exploitability_score": exploitability,
            "impact_score": impact
        })

    elif 'cvssMetricV31' in metrics:
        cvss = metrics['cvssMetricV31'][0]
        cvss_data = cvss['cvssData']
        cvss_result.update({
            "cvss_score": float(cvss_data['baseScore']),
            "cvss_severity": cvss_data.get('baseSeverity', 'UNKNOWN'),
            "vector_string": cvss_data['vectorString'],
            "exploitability_score": cvss.get('exploitabilityScore'),
            "impact_score": cvss.get('impactScore')
        })

    elif 'cvssMetricV30' in metrics:
        cvss = metrics['cvssMetricV30'][0]
        cvss_data = cvss['cvssData']
        cvss_result.update({
            "cvss_score": float(cvss_data['baseScore']),
            "cvss_severity": cvss_data.get('baseSeverity', 'UNKNOWN'),
            "vector_string": cvss_data['vectorString'],
            "exploitability_score": cvss.get('exploitabilityScore'),
            "impact_score": cvss.get('impactScore')
        })

    elif 'cvssMetricV2' in metrics:
        cvss = metrics['cvssMetricV2'][0]
        cvss_data = cvss['cvssData']
        cvss_result.update({
            "cvss_score": float(cvss_data['baseScore']),
            "cvss_severity": cvss.get('baseSeverity', 'UNKNOWN'),
            "vector_string": cvss_data['vectorString'],
            "exploitability_score": cvss.get('exploitabilityScore'),
            "impact_score": cvss.get('impactScore')
        })

    return cvss_result


# ----------------- GitHub Exploits -----------------
def search_github_exploits(cve_id):
    api_url = f"https://api.github.com/search/repositories?q={cve_id}"
    headers = {"Accept": "application/vnd.github.v3+json"}
    response = requests.get(api_url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        return "yes" if data.get("total_count", 0) > 0 else "no", data.get("total_count", 0)
    return "no", 0

# ----------------- Main CSV Processor -----------------
def process_csv(input_path, output_path):
    kev_list = load_cisa_kev()
    with open(input_path, newline='') as infile, open(output_path, 'w', newline='') as outfile:
        reader = csv.DictReader(infile)
        fieldnames = reader.fieldnames + [
            "epss_score", "epss_percentile",
            "cvss_base_score", "cvss_severity", "cvss_vector",
            "exploitability_score", "impact_score",
            "cisa_kev", "github_exploit_available", "github_exploit_count",
            "exploit", "Exploit_likelyhood", "r_direct"
        ]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            cve_id = row['cve_id']
            epss_score_raw, epss_percentile = get_epss_score(cve_id)
            cvss = get_nvd_details(cve_id)
            github_exploit, github_count = search_github_exploits(cve_id)
            is_kev = "yes" if cve_id in kev_list else "no"

            # Exploit weight
            if is_kev == "yes" and github_exploit == "yes":
                exploit = 1
            elif is_kev == "yes":
                exploit = 0.7
            elif github_exploit == "yes":
                exploit = 0.4
            else:
                exploit = 0

            try:
                exploitability_score = float(cvss.get("exploitability_score") or 0)
                impact_score = float(cvss.get("impact_score") or 0)
                epss_score = float(epss_score_raw or 0)

                # Normalize
                norm_exploitability = normalize(exploitability_score, 0, 8.22)
                norm_impact = normalize(impact_score, 0, 7.52)
                norm_epss = normalize(epss_score, 0, 1)
                norm_exploit = normalize(exploit, 0, 1)

                # Weighted formula
                exploit_Likelihood = round((0.4 * norm_exploitability) +
                                           (0.4 * norm_epss) +
                                           (0.2 * norm_exploit), 5)

                r_direct = round(norm_impact * exploit_likelyhood, 5)

            except Exception as e:
                print(f"[Error computing scores for {cve_id}]: {e}")
                exploitability_score = impact_score = exploit_likelyhood = r_direct = 0

            row.update({
                "epss_score": epss_score,
                "epss_percentile": epss_percentile,
                "cvss_base_score": cvss.get("cvss_score", ""),
                "cvss_severity": cvss.get("cvss_severity", ""),
                "cvss_vector": cvss.get("vector_string", ""),
                "exploitability_score": exploitability_score,
                "impact_score": impact_score,
                "cisa_kev": is_kev,
                "github_exploit_available": github_exploit,
                "github_exploit_count": github_count,
                "exploit": exploit,
                "Exploit_likelyhood": exploit_likelyhood,
                "r_direct": r_direct
            })
            writer.writerow(row)

    # Ranking
    df = pd.read_csv(output_path)
    df['rank'] = df['r_direct'].rank(method='dense', ascending=False).astype(int)
    df = df.sort_values(by='rank')
    df.to_csv(output_path, index=False)
    print(f"✅ CVE processing and ranking complete. Output saved to: {output_path}")
    return df, kev_list

# ----------------- Evaluation -----------------
def evaluate_results(df, kev_list):
    print("\n🔎 Running evaluation of risk ranking...")

    kev_df = df[df['cve_id'].isin(kev_list)]

    def precision_at_k(k):
        top_k = df.head(k)
        hits = sum(top_k['cve_id'].isin(kev_list))
        return hits / k if k > 0 else 0

    for k in [10, 20, 50]:
        print(f"📌 Precision@{k}: {precision_at_k(k):.2f} "
              f"({sum(df.head(k)['cve_id'].isin(kev_list))}/{k} are KEV CVEs)")

    if not kev_df.empty:
        mean_rank = kev_df['rank'].mean()
        print(f"📌 Mean Rank of KEV CVEs: {mean_rank:.2f}")
    else:
        print("📌 No KEV CVEs found in dataset for evaluation.")

    if "epss_score" in df and df['epss_score'].notna().sum() > 0:
        corr = df['r_direct'].corr(df['epss_score'])
        print(f"📌 Correlation between r_direct and EPSS: {corr:.2f}")
    else:
        print("📌 Not enough EPSS data for correlation.")

    print("✅ Evaluation complete.")

# ----------------- Run -----------------
input_file = "d:/mtech_project/input_cve_list.csv"
output_file = "d:/mtech_project/output_cve_details_renormalized.csv"

df, kev_list = process_csv(input_file, output_file)
evaluate_results(df, kev_list)

end_time = time.time()  
elapsed_time = end_time - start_time
print(f"\n⏳ Script execution time: {elapsed_time:.2f} seconds")


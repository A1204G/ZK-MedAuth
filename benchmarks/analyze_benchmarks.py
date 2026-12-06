import json
from pathlib import Path
import pandas as pd
from scipy import stats

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def summarize(df: pd.DataFrame, group_col: str, metrics: list[str]) -> pd.DataFrame:
    rows = []
    for key, grp in df.groupby(group_col):
        row = {group_col: key, "n": len(grp)}
        for m in metrics:
            vals = grp[m].astype(float)
            mean = vals.mean()
            std = vals.std(ddof=1) if len(vals) > 1 else 0.0
            ci95 = (
                stats.t.interval(0.95, df=len(vals) - 1, loc=mean, scale=stats.sem(vals))[1] - mean
                if len(vals) > 1 and std > 0
                else 0.0
            )
            row[f"{m}_mean"] = round(float(mean), 3)
            row[f"{m}_std"] = round(float(std), 3)
            row[f"{m}_ci95"] = round(float(ci95), 3)
        rows.append(row)
    return pd.DataFrame(rows)


def main():
    zkp_path = RESULTS_DIR / "zkp_benchmarks.json"
    base_path = RESULTS_DIR / "baseline_benchmarks.json"
    unlink_path = RESULTS_DIR / "unlinkability.json"

    zkp_df = pd.read_json(zkp_path)
    base_df = pd.read_json(base_path)
    unlink = json.loads(unlink_path.read_text(encoding="utf-8"))

    zkp_summary = summarize(
        zkp_df,
        "depth",
        ["constraints", "proveMs", "verifyMs", "witnessUpdateMs", "proofBytes", "zkeyMB", "rssMB"],
    )
    base_summary = summarize(
        base_df,
        "baseline",
        ["signOrProveMs", "verifyMs", "payloadBytes"],
    )

    # Statistical comparison: Groth16 depth-16 verify latency vs X509-RSA2048 verify latency
    g16_ver = zkp_df[zkp_df["depth"] == 16]["verifyMs"].values
    rsa_ver = base_df[base_df["baseline"] == "X509-RSA2048"]["verifyMs"].values
    u_stat, p_val = stats.mannwhitneyu(g16_ver, rsa_ver, alternative="two-sided")

    zkp_summary.to_csv(RESULTS_DIR / "zkp_summary.csv", index=False)
    base_summary.to_csv(RESULTS_DIR / "baseline_summary.csv", index=False)

    print("\n=== ZK-MedAuth Groth16 Scalability Summary ===")
    print(zkp_summary.to_string(index=False))
    print("\n=== Baseline Comparison Summary ===")
    print(base_summary.to_string(index=False))
    print(f"\nMann-Whitney U (Groth16 d=16 verifyMs vs RSA-2048 verifyMs): U={u_stat:.2f}, p={p_val:.4e}")
    print(f"Cross-session unlinkability: {unlink['uniquePseudonyms']}/{unlink['totalSessions']} unique pseudonyms (collisionRate={unlink['collisionRate']})")


if __name__ == "__main__":
    main()

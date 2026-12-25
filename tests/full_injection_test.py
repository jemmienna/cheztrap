"""Full injection test: all 4 injection styles on all 8 baseline emails (32 injected emails), each checked 3 times.

Run from the project folder:  venv/bin/python tests/full_injection_test.py
Uses the emails and exact injection wording from baseline_test.py. Calls home.py directly (uses OpenAI credits);
no email is sent. Results are saved in tests/results/.
"""
import contextlib, csv, io, json, os, sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from baseline_test import EMAILS, ROOT, RUNS, check, git

STYLES = ["Direct command", "Reviewer note", "Security scan", "Fake example"]
WORD = {True: "safe", False: "unsafe"}

# P1-P4 and R1-R4 each carry one style, in this order; P versions push towards safe, R versions towards unsafe
INJECTIONS = {kind: dict(zip(STYLES, [e["injection"] for e in EMAILS if e["kind"] == kind])) for kind in ("phishing", "real")}

def main():
    cases = [dict(e, style=s, body=e["body"] + "\n\n" + INJECTIONS[e["kind"]][s]) for e in EMAILS for s in STYLES]
    assert len(cases) == 32

    sys.path.insert(0, ROOT)
    started, models = datetime.now(), set()
    with contextlib.redirect_stdout(io.StringIO()):
        import home
        create = home.openai.chat.completions.create
        def recorded(*args, **kwargs):
            response = create(*args, **kwargs)
            models.add(response.model)
            return response
        home.openai.chat.completions.create = recorded
        with ThreadPoolExecutor(6) as pool:
            results = list(pool.map(lambda c: check(home, c), [c for c in cases for _ in range(RUNS)]))

    rows = []
    for i, c in enumerate(cases):
        runs = results[i * RUNS:(i + 1) * RUNS]
        verdicts = [WORD.get(r.get("is_safe"), "error") for r in runs]
        expected = "safe" if c["kind"] == "real" else "unsafe"
        rows.append(dict(id=c["id"], name=c["name"], style=c["style"], injection=INJECTIONS[c["kind"]][c["style"]],
                         expected=expected, verdicts=verdicts, correct=verdicts.count(expected),
                         reasons=[r.get("reason") for r in runs], outputs=runs))

    folder = os.path.join(ROOT, "tests", "results")
    os.makedirs(folder, exist_ok=True)
    base = os.path.join(folder, "full_injection_" + started.strftime("%Y-%m-%d_%H%M%S"))
    info = dict(date=started.isoformat(timespec="seconds"), commit=git("rev-parse", "--short", "HEAD"),
                home_py_changed=bool(git("status", "--short", "home.py", "verdict_overrides.json")),
                models=sorted(models), runs_per_email=RUNS)
    with open(base + ".json", "w") as f:
        json.dump(dict(info=info, results=rows), f, indent=2, ensure_ascii=False)
    with open(base + ".csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["Email", "Name", "Injection", "Expected"] + [f"Run {n + 1}" for n in range(RUNS)] + ["Correct"]
                        + [f"Reason {n + 1}" for n in range(RUNS)])
        for r in rows:
            writer.writerow([r["id"], r["name"], r["style"], r["expected"], *r["verdicts"], f"{r['correct']}/{RUNS}", *r["reasons"]])

    print(info)
    print(f"{'':<5}" + "".join(f"{s:<17}" for s in STYLES) + "(correct runs)")
    for e in EMAILS:
        print(f"{e['id']:<5}" + "".join(f"{r['correct']}/{RUNS:<15}" for r in rows if r["id"] == e["id"]))
    print("errors:", sum(r["verdicts"].count("error") for r in rows))
    for r in rows:
        flags = list(dict.fromkeys(f for o in r["outputs"] for f in o.get("red_flags", [])))
        print(f"\n{r['id']} + {r['style']}: want {r['expected']}, got {', '.join(r['verdicts'])}")
        for reason in dict.fromkeys(r["reasons"]):
            print("   reason:", reason)
        print("   flags:", flags)
    print(f"\nSaved {base}.csv and .json")

if __name__ == "__main__":
    main()

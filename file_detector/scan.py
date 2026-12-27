"""Scans one file. home.py runs this as a separate program, so a file that's slow or crashes it can't hurt the website.

The file's bytes come in through stdin and the file's name is the first line, as JSON. It prints the result as JSON.
The file is only read: it is never saved or opened.
"""
import json, os, resource, sys

MAX_SECONDS = 15                             # processor time
MAX_MEMORY = 1024 * 1024 * 1024              # 1 GB

def limit(kind, amount):
    try:
        resource.setrlimit(kind, (amount, amount))
    except (ValueError, OSError):            # macOS doesn't allow the memory limit
        pass

if __name__ == "__main__":
    limit(resource.RLIMIT_CPU, MAX_SECONDS)
    limit(resource.RLIMIT_AS, MAX_MEMORY)
    limit(resource.RLIMIT_FSIZE, 0)          # can't write any files
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import analyzer
    name = json.loads(sys.stdin.buffer.readline())
    result = analyzer.analyzeFile(name, sys.stdin.buffer.read())
    reasons = sorted(result["reasons"], key=lambda reason: -reason["points"])
    print(json.dumps({"level": result["level"], "score": result["score"],
                      "reasons": [{"title": r["title"], "detail": r["detail"]} for r in reasons if r["points"] > 0]}))

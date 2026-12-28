"""Summarize Integration duration samples without changing the test result."""

import collections
import pathlib
import sys
import xml.etree.ElementTree as ET


def seconds(value):
    hours, minutes, secs = value.split(":")
    return int(hours) * 3600 + int(minutes) * 60 + float(secs)


def cell(value):
    return value.replace("|", r"\|").replace("\n", " ")


def main(directory):
    files = sorted(directory.glob("*.trx"))
    if len(files) != 1:
        print(f"Integration timing unavailable. Expected one TRX, found {len(files)}.")
        return

    root = ET.parse(files[0]).getroot()
    classes = {
        item.get("id"): method.get("className")
        for item in root.findall(".//{*}UnitTest")
        if (method := item.find("{*}TestMethod")) is not None
    }
    cases = []
    totals = collections.defaultdict(float)
    for result in root.findall(".//{*}UnitTestResult"):
        if not result.get("duration") or result.get("outcome") == "NotExecuted":
            continue
        duration = seconds(result.attrib["duration"])
        name = result.get("testName", "(unknown)")
        cases.append((duration, name))
        totals[classes.get(result.get("testId")) or "(unknown)"] += duration

    print("### Integration test durations\n")
    print("TRX case durations include test setup and cleanup. Class totals sum case durations.\n")
    for heading, entries, limit in [
        ("Slowest cases", cases, 20),
        ("Slowest classes", [(value, name) for name, value in totals.items()], 10),
    ]:
        print(f"#### {heading}\n")
        print("| Name | Seconds |\n| --- | ---: |")
        for duration, name in sorted(entries, reverse=True)[:limit]:
            print(f"| {cell(name)} | {duration:.3f} |")
        print()


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))

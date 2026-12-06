"""F06-A measured synthetic workload
no personal or external database."""

import json
import os
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import median

import pytest
import sqlalchemy as sa
from test_rls import accounts as accounts

from careertrack.applications import ApplicationService, DuplicateConfirmation
from careertrack.campaign import CampaignService
from careertrack.models import Application


def measure(operation):
    samples = []
    tracemalloc.start()
    for _ in range(3):
        start = time.perf_counter()
        operation()
        samples.append(time.perf_counter() - start)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "median_seconds": median(samples),
        "max_seconds": max(samples),
        "python_peak_mib": peak / 1048576,
    }


def test_synthetic_scale_and_concurrency(accounts):
    service = ApplicationService(accounts.authorization)
    campaign = CampaignService(accounts.authorization)
    report = {}
    for size in [100, 1000, 5000]:
        with accounts.authorization.transaction(accounts.a) as scope:
            previous = scope.application_count()
            scope._session.execute(
                sa.insert(Application),
                [
                    {
                        "owner_id": accounts.a.user_id,
                        "company": f"Synthetic {i}",
                        "role": "Dev",
                        "application_date": __import__("datetime").date(2026, 1, 1),
                        "notes": "x" * 1000,
                    }
                    for i in range(previous, size)
                ],
            )

        def duplicates():
            with pytest.raises(DuplicateConfirmation):
                service.create(accounts.a, {"company": "Synthetic 50", "role": "Dev"})

        report[str(size)] = {
            "page": measure(lambda: service.list(accounts.a, page=10000)),
            "metrics": measure(lambda: campaign.indicators(accounts.a)),
            "duplicate": measure(duplicates),
            "csv": measure(lambda: campaign.export_csv(accounts.a)),
        }
        assert service.list(accounts.b)["total"] == 1
        assert campaign.indicators(accounts.b)["counts"]["total"] == 1
        assert "Synthetic 50" not in campaign.export_csv(accounts.b)
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(
                lambda i: campaign.indicators(accounts.a if i % 2 == 0 else accounts.b)["counts"][
                    "total"
                ],
                range(8),
            )
        )
    assert results == [5000, 1, 5000, 1, 5000, 1, 5000, 1]
    report["concurrency"] = {
        "workers": 4,
        "requests": 8,
        "seconds": time.perf_counter() - start,
        "isolated": True,
    }
    path = Path(os.environ.get("CAREERTRACK_TEST_ARTIFACTS", ".test-artifacts"))
    path.mkdir(parents=True, exist_ok=True)
    (path / "performance.json").write_text(json.dumps(report, indent=2) + "\n")


def test_real_libreoffice_csv_formula_injection(accounts, tmp_path):
    import shutil
    import subprocess
    import zipfile
    from xml.etree import ElementTree as ET

    service = ApplicationService(accounts.authorization)
    service.create(
        accounts.a,
        {"company": "=1+1", "role": "CSV Calc", "notes": "\t@SUM(1)", "platform": "\ufeff=SUM(1)"},
    )
    path = tmp_path / "synthetic.csv"
    path.write_text(
        CampaignService(accounts.authorization).export_csv(accounts.a), encoding="utf-8"
    )
    executable = shutil.which("libreoffice")
    assert executable, "LibreOffice required for real CSV validation; no silent skip."
    result = subprocess.run(
        [
            executable,
            "-env:UserInstallation=" + (tmp_path / "profile").as_uri(),
            "--headless",
            "--convert-to",
            "xlsx",
            "--outdir",
            str(tmp_path),
            str(path),
        ],
        capture_output=True,
        timeout=45,
    )
    assert result.returncode == 0 and path.with_suffix(".xlsx").is_file()
    with zipfile.ZipFile(path.with_suffix(".xlsx")) as archive:
        sheets = [
            n
            for n in archive.namelist()
            if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        ]
        assert sheets
        for sheet in sheets:
            root = ET.fromstring(archive.read(sheet))
            assert not list(
                root.iter("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}f")
            )
        strings = archive.read("xl/sharedStrings.xml").decode()
        assert "SUM(1)" in strings and "1+1" in strings
    output = Path(os.environ.get("CAREERTRACK_TEST_ARTIFACTS", ".test-artifacts"))
    output.mkdir(parents=True, exist_ok=True)
    (output / "spreadsheet.json").write_text(
        json.dumps(
            {
                "engine": "LibreOffice Calc headless",
                "conversion": "CSV to XLSX",
                "formula_cells": 0,
                "attack_text_preserved": True,
            }
        )
        + "\n"
    )

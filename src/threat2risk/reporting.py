"""Local report bundles derived from a single persisted assessment comparison."""

import html
from collections import Counter
from math import ceil
import json
import re
import shutil
import tempfile
from pathlib import Path

from threat2risk._validation import ValidationError
from threat2risk.assessment_store import compare_assessment
from threat2risk.persistence import Repository

PERSPECTIVES = ("inherent", "current", "target")
RATING_COLUMNS = [f"{perspective.title()} {field}" for perspective in PERSPECTIVES
                  for field in ("likelihood", "impact", "score", "label")]


def _rating_values(ratings: dict | None) -> list:
    return [ratings[perspective][field] if ratings else None for perspective in PERSPECTIVES
            for field in ("likelihood", "impact", "score", "label")]


def _estimates(proposal: dict) -> dict | None:
    estimates = proposal["observation"]["ratings"]
    return {key: value["rating"] for key, value in estimates.items()} if estimates else None


def _register_ratings(risk: dict) -> dict:
    return {key: risk[f"{key}_rating"] for key in PERSPECTIVES}


def _locator(source: dict) -> str:
    return f"Page {source['page']}" if source["page"] is not None else f"Section {source['section']}"


def _source_label(source: dict) -> str:
    return f"{source['document_id']} · {_locator(source)}"


def _citation_row(proposal_id: str, observation_id: str, role: str, citation: dict) -> list:
    return [proposal_id, role, citation["document_id"], _locator(citation), citation["title"],
            citation["version"], citation["fingerprint"], citation["excerpt"], observation_id,
            citation["source_type"], citation["publisher"], citation["published_on"], citation["source_url"]]


def _priority(proposal: dict) -> int:
    ratings = _estimates(proposal)
    if ratings:
        return ratings["current"]["score"]
    baseline = proposal["baseline_risk"]
    return baseline["current_rating"]["score"] if baseline else 0


def _accepted_payload(risk: dict, proposals: dict) -> dict | None:
    proposal = proposals.get(risk["reviewed_proposal_id"])
    if proposal is None:
        return None
    revision_id = risk["reviewed_revision_id"]
    if revision_id is None:
        return proposal["original_draft"]
    return next(item["payload"] for item in proposal["revision_history"] if item["revision_id"] == revision_id)


def _score_value(rating: dict | None) -> int | None:
    return rating["score"] if rating else None


def _difference(old: dict | None, new: dict | None) -> int | None:
    return new["score"] - old["score"] if old and new else None


def _current(proposal: dict | None) -> dict | None:
    ratings = _estimates(proposal) if proposal else None
    return ratings["current"] if ratings else None


def _priority_basis(proposal: dict) -> str:
    if _current(proposal):
        return "Active residual"
    return "Baseline residual (review)" if proposal["baseline_risk"] else "Unscored"


def _comparison_rows(comparison: dict) -> list[dict]:
    """One row per canonical finding plus baseline risks without a finding."""
    reviewed = {risk["id"]: risk for risk in comparison["reviewed_register"]}
    proposals = sorted(comparison["proposals"], key=_priority, reverse=True)
    observed_risks = {proposal["risk_id"] for proposal in proposals}
    entries = [(proposal, proposal["baseline_risk"], reviewed.get(proposal["risk_id"])) for proposal in proposals]
    entries.extend((None, risk, reviewed.get(risk["id"])) for risk in comparison["baseline_risks"]
                   if risk["id"] not in observed_risks)
    rows = []
    for proposal, baseline, accepted in entries:
        active = _estimates(proposal) if proposal else None
        original = _current(proposal["original_draft"]) if proposal else None
        old = baseline["current_rating"] if baseline else None
        draft = active["current"] if active else None
        current = accepted["current_rating"] if accepted else None
        accepted_proposal = accepted["reviewed_proposal_id"] if accepted else None
        rows.append({
            "Risk ID": proposal["risk_id"] if proposal else baseline["id"],
            "Risk": proposal["risk_name"] if proposal else baseline["name"],
            "Observation": proposal["observation"]["id"] if proposal else None,
            "Owner": proposal["owner_role"] if proposal else baseline["owner_role"],
            "Classification": proposal["classification"] if proposal else "baseline only",
            "Review status": proposal["review_status"] if proposal else None,
            "Priority score": (_priority(proposal) or None) if proposal else None,
            "Priority basis": _priority_basis(proposal) if proposal else "No new finding",
            "Baseline residual score": _score_value(old),
            "Baseline residual band": old["label"] if old else None,
            "Original draft residual score": _score_value(original),
            "Active residual score": _score_value(draft),
            "Active residual band": draft["label"] if draft else None,
            "Draft score change": _difference(old, draft),
            "Reviewed residual score": _score_value(current),
            "Reviewed residual band": current["label"] if current else None,
            "Reviewed score change": _difference(old, current),
            "Active target score": _score_value(active["target"]) if active else None,
            "Reviewed target score": _score_value(accepted["target_rating"]) if accepted else None,
            "Reviewed state": ("Accepted version" if accepted_proposal else
                               "Baseline retained" if accepted else "No register entry"),
            "Proposal ID": proposal["proposal_id"] if proposal else None,
            "Active revision": proposal["active_revision_id"] if proposal else None,
            "Accepted proposal": accepted_proposal,
            "Accepted revision": accepted["reviewed_revision_id"] if accepted else None,
            "Source": _source_label(proposal["observation"]["source"]) if proposal else None,
        })
    return rows


def _summary(comparison: dict) -> dict:
    proposals = comparison["proposals"]
    observations = comparison["observations"]
    ratings = [_current(proposal) for proposal in proposals]
    scored = [rating for rating in ratings if rating is not None]
    baseline_bands = Counter(risk["current_rating"]["label"] for risk in comparison["baseline_risks"])
    draft_bands = Counter(rating["label"] for rating in scored)
    reviewed_bands = Counter(risk["current_rating"]["label"] for risk in comparison["reviewed_register"])
    bands = comparison["company_context"]["risk_methodology"]["ratings"]
    distribution = [[band["label"], baseline_bands[band["label"]], draft_bands[band["label"]], reviewed_bands[band["label"]]]
                    for band in sorted(bands, key=lambda band: band["min"])]
    return {
        "baseline": len(comparison["baseline_risks"]), "reviewed": len(comparison["reviewed_register"]),
        "observations": len(observations), "findings": len(proposals),
        "duplicates": sum(bool(item["duplicate_of"]) for item in observations),
        "scored": len(scored), "unscored": len(proposals) - len(scored),
        "statuses": Counter(proposal["review_status"] for proposal in proposals),
        "classes": Counter(proposal["classification"] for proposal in proposals),
        "requests": sum(len(proposal["evidence_requests"]) for proposal in proposals),
        "distribution": distribution,
    }


def _write_workbook(comparison: dict, path: Path, workbook) -> None:
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    methodology = comparison["company_context"]["risk_methodology"]
    bands = sorted(methodology["ratings"], key=lambda band: band["min"])
    palette = ("E1F2E6", "FFF1CC", "FCE0C4", "F7C7C7")
    band_fills = {band["label"]: palette[round(index * 3 / max(1, len(bands) - 1))]
                  for index, band in enumerate(bands)}

    def sheet(title: str, headers: list[str], rows: list[list], *, freeze: str = "A2") -> None:
        worksheet = workbook.create_sheet(title)
        worksheet.sheet_view.showGridLines = False
        worksheet.append(headers)
        for row_index, row in enumerate(rows, 2):
            for column_index, value in enumerate(row, 1):
                cell = worksheet.cell(row=row_index, column=column_index)
                if isinstance(value, str):
                    # Text from sources and analyst inputs must never become Excel formulas.
                    value = ILLEGAL_CHARACTERS_RE.sub("�", value)
                    if len(value) > 32767:
                        value = value[:32732] + "… (see comparison.json)"
                    cell.value = value
                    cell.data_type = "s"
                else:
                    cell.value = value
                header = headers[column_index - 1]
                fill = "F2F6FA" if row_index % 2 == 0 else "FFFFFF"
                if header.endswith((" label", " band")) or header == "Band":
                    fill = band_fills.get(value, fill)
                cell.fill = PatternFill("solid", fgColor=fill)
                cell.font = Font(name="Calibri", color="24354B", size=11)
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                if header.endswith("score change") and isinstance(value, int):
                    cell.number_format = "+0;-0;0"
        worksheet.freeze_panes = freeze
        worksheet.auto_filter.ref = worksheet.dimensions
        worksheet.row_dimensions[1].height = 32
        for cell in worksheet[1]:
            cell.font = Font(name="Calibri", bold=True, color="FFFFFF", size=11)
            cell.fill = PatternFill("solid", fgColor="203A55")
            cell.alignment = Alignment(vertical="center", wrap_text=True)
        widths = []
        for index, column in enumerate(worksheet.columns, 1):
            header = headers[index - 1]
            limit = 76 if title == "Assessment" and index == 2 else 54
            if header.endswith(" ID") or header in {"Proposal ID", "Fingerprint", "Accepted proposal", "Accepted revision", "Active revision"}:
                limit = 32
            if header.endswith((" score", " likelihood", " impact", " band", " label", " score change")):
                limit = 22
            width = min(limit, max(14, max(len(str(cell.value or "")) for cell in column) + 2))
            widths.append(width)
            worksheet.column_dimensions[get_column_letter(index)].width = width
        for row_index, row in enumerate(worksheet.iter_rows(min_row=2), 2):
            # Estimate wrapped lines so ordinary evidence and treatment text is visible.
            lines = max((sum(max(1, ceil(len(line) / max(1, width - 2)))
                             for line in str(cell.value or "").split("\n"))
                         for cell, width in zip(row, widths)), default=1)
            worksheet.row_dimensions[row_index].height = min(180, max(24, 15 * lines + 6))

    workbook.remove(workbook.active)
    proposals = {item["proposal_id"]: item for item in comparison["proposals"]}
    reviewed_by_id = {risk["id"]: risk for risk in comparison["reviewed_register"]}
    summary = _summary(comparison)
    sheet("Assessment", ["Field", "Value"], [
        ["Assessment ID", comparison["assessment_id"]], ["Company", comparison["company_context"]["company"]["name"]],
        ["Fictional", comparison["fictional"]], ["Baseline date", comparison["baseline_date"]],
        ["Assessment date", comparison["assessment_date"]], ["Company fingerprint", comparison["company_fingerprint"]],
        ["Risk appetite", methodology["risk_appetite"]], ["Scoring methodology", methodology["scoring_note"]],
        ["Baseline risks", summary["baseline"]], ["Reviewed risks", summary["reviewed"]],
        ["Observations", summary["observations"]], ["Duplicate associations", summary["duplicates"]],
        ["Canonical findings", summary["findings"]], ["Scored active findings", summary["scored"]],
        ["Unscored active findings", summary["unscored"]],
        *[[f"Active {status}", summary["statuses"][status]] for status in ("pending", "accepted", "rejected")],
        *[[f"Classification: {classification}", count] for classification, count in sorted(summary["classes"].items())],
        ["Evidence requests", summary["requests"]],
        ["Interpretation", "Active findings show the latest draft and its analyst review status. The reviewed register shows accepted versions and retained baseline risks. Target ratings are conditional estimates."],
        ["Priority", "Sort by active residual score, or baseline residual score for unscored linked findings. Blank priority means no assigned score. Unknown evidence and specialist requirements remain explicit."],
        ["Comparison", "Risk comparison includes one row per canonical finding and each baseline risk without a finding. Repeated risk IDs can occur for different findings. Register and residual profile counts use separate populations."],
        ["Treatment", "Actions are proposed. Analyst review records do not establish treatment completion or management risk acceptance."],
    ])
    comparisons = _comparison_rows(comparison)
    sheet("Risk comparison", list(comparisons[0]), [list(row.values()) for row in comparisons], freeze="C2")
    sheet("Residual profile", ["Band", "Baseline risks", "Scored active findings", "Reviewed risks"], summary["distribution"])

    risk_columns = ["Risk ID", "Risk", "Owner", "Assets", "Controls", *RATING_COLUMNS]
    baseline_rows = []
    for risk in comparison["baseline_risks"]:
        baseline_rows.append([risk["id"], risk["name"], risk["owner_role"], ", ".join(risk["asset_ids"]),
                              ", ".join(risk["control_ids"]), *_rating_values(_register_ratings(risk)), risk["baseline_rationale"]])
    sheet("Baseline", risk_columns + ["Baseline rationale"], baseline_rows, freeze="C2")

    reviewed_rows = []
    for risk in comparison["reviewed_register"]:
        accepted = _accepted_payload(risk, proposals)
        source = _source_label(accepted["observation"]["source"]) if accepted else None
        treatment = accepted["observation"]["treatment"] if accepted else None
        rationale = risk.get("assessment_rationale", {})
        event = None
        if accepted:
            history = proposals[risk["reviewed_proposal_id"]]["review_history"]
            event = next(item for item in reversed(history) if item["revision_id"] == risk["reviewed_revision_id"])
        reviewed_rows.append([risk["id"], risk["name"], risk["owner_role"], ", ".join(risk["asset_ids"]),
                              ", ".join(risk["control_ids"]), *_rating_values(_register_ratings(risk)),
                              risk["reviewed_proposal_id"], risk["reviewed_revision_id"], source,
                              "Accepted version" if accepted else "Baseline retained",
                              risk.get("baseline_rationale"), *[rationale.get(key) for key in PERSPECTIVES],
                              treatment["option"] if treatment else None, treatment["owner_role"] if treatment else None,
                              treatment["action"] if treatment else None, event["review_id"] if event else None,
                              event["analyst"] if event else None, event["reviewed_at"] if event else None,
                              event["rationale"] if event else None])
    sheet("Reviewed register", risk_columns + ["Accepted proposal", "Accepted revision", "Accepted source",
          "Register state", "Baseline rationale", *[f"{key.title()} rationale" for key in PERSPECTIVES],
          "Treatment option", "Treatment owner", "Treatment action", "Accepted review ID", "Analyst", "Reviewed at",
          "Decision rationale"], reviewed_rows, freeze="C2")

    draft_rows, treatment_rows, source_rows, request_rows = [], [], [], []
    control_rows, revision_rows, review_rows = [], [], []
    controls = {item["id"]: item for item in comparison["company_context"]["controls"]}
    for proposal in sorted(proposals.values(), key=_priority, reverse=True):
        observation = proposal["observation"]
        proposal_id = proposal["proposal_id"]
        source = observation["source"]
        baseline = proposal["baseline_risk"]
        active = _estimates(proposal)
        accepted = reviewed_by_id.get(proposal["risk_id"])
        estimates = observation["ratings"]
        draft_rows.append([
            proposal_id, observation["id"], proposal["risk_id"], proposal["risk_name"], proposal["owner_role"],
            proposal["classification"], proposal["review_status"], proposal["active_revision_id"],
            baseline["current_rating"]["score"] if baseline else None, *_rating_values(_estimates(proposal)),
            _source_label(source), ", ".join(proposal["asset_ids"]), ", ".join(proposal["control_ids"]),
            ", ".join(observation["evidence_ids"]), observation["business_consequence"],
            "\n".join(proposal["review_reasons"]), "\n".join(observation["uncertainties"]),
            _priority(proposal) or None, _priority_basis(proposal), observation["applicability"], observation["safety_related"],
            observation["mapping_rationale"], "\n".join(observation["assumptions"]), proposal["reason"],
            *[estimates[key]["rationale"] if estimates else None for key in PERSPECTIVES],
        ])
        treatment = observation["treatment"]
        if treatment:
            treatment_rows.append([proposal_id, proposal["risk_id"], proposal["risk_name"], _score_value(active["current"]) if active else None,
                                   proposal["review_status"], proposal["active_revision_id"], treatment["option"],
                                   treatment["owner_role"], treatment["action"], _source_label(source),
                                   observation["id"], proposal["owner_role"], _priority(proposal) or None,
                                   _priority_basis(proposal), _score_value(active["target"]) if active else None,
                                   active["target"]["label"] if active else None,
                                   baseline["current_rating"]["score"] if baseline else None,
                                   accepted["current_rating"]["score"] if accepted else None,
                                   accepted["reviewed_proposal_id"] if accepted else None,
                                   accepted["reviewed_revision_id"] if accepted else None,
                                   proposal["classification"], "\n".join(proposal["review_reasons"]),
                                   ", ".join(observation["evidence_ids"])])
        citations = [("Threat", source)] + [(item["technique_id"], item["source"]) for item in observation["attack_techniques"]]
        for role, citation in citations:
            source_rows.append(_citation_row(proposal_id, observation["id"], role, citation))
        for request in proposal["evidence_requests"]:
            request_rows.append([proposal_id, proposal["risk_id"], request["control_id"], request["owner_role"],
                                 request["reason"], ", ".join(request["evidence_ids"]), proposal["review_status"],
                                 observation["id"], proposal["active_revision_id"], _priority(proposal) or None,
                                 _priority_basis(proposal), _source_label(source)])
        for assessment in proposal["control_assessments"]:
            control = controls[assessment["control_id"]]
            control_rows.append([proposal_id, observation["id"], proposal["risk_id"], control["id"], control["name"],
                                 control["owner_role"], assessment["as_of"], assessment["freshness"], assessment["effectiveness"],
                                 ", ".join(item["id"] for item in assessment["evidence"]),
                                 ", ".join(item["id"] for item in proposal["cited_evidence"] if item["control_id"] == control["id"]),
                                 assessment["reason"]])
        for revision in proposal["revision_history"]:
            payload = revision["payload"]
            revision_estimates = payload["observation"]["ratings"]
            revision_rows.append([proposal_id, observation["id"], revision["revision_id"], revision["previous_revision_id"],
                                  revision["analyst"], revision["revised_at"], revision["rationale"], payload["classification"],
                                  *_rating_values(_estimates(payload)),
                                  *[revision_estimates[key]["rationale"] for key in PERSPECTIVES]])
        for event in proposal["review_history"]:
            review_rows.append([event["sequence"], event["review_id"], proposal_id, observation["id"], event["revision_id"],
                                event["decision"], event["previous_status"], event["analyst"], event["reviewed_at"],
                                event["rationale"]])
    sheet("Active drafts", ["Proposal ID", "Observation", "Risk ID", "Risk", "Owner", "Classification", "Review status",
                            "Active revision", "Baseline current score", *RATING_COLUMNS, "Source", "Assets", "Controls",
                            "Cited evidence", "Business consequence", "Review requirements", "Uncertainty",
                            "Priority score", "Priority basis", "Applicability", "Safety related", "Mapping rationale",
                            "Assumptions", "Classification rationale", *[f"{key.title()} rationale" for key in PERSPECTIVES]], draft_rows,
          freeze="C2")
    sheet("Treatment plan", ["Proposal ID", "Risk ID", "Risk", "Draft residual score", "Review status", "Active revision",
                              "Option", "Treatment owner", "Action", "Source", "Observation", "Risk owner", "Priority score",
                              "Priority basis", "Active target score", "Active target band", "Baseline residual score",
                              "Reviewed residual score", "Accepted proposal", "Accepted revision", "Classification",
                              "Review requirements", "Cited evidence"], treatment_rows, freeze="C2")
    observation_rows = []
    for association in comparison["observations"]:
        observation = association["observation"]
        citation = observation["source"]
        observation_rows.append([association["observation_id"], association["proposal_id"], association["classification"],
                                 association["canonical_classification"], association["duplicate_of"], association["risk_id"],
                                 association["baseline_risk_id"], association["active_revision_id"], association["review_status"],
                                 _source_label(citation), citation["fingerprint"]])
        if association["duplicate_of"]:
            source_rows.append(_citation_row(association["proposal_id"], association["observation_id"], "Duplicate observation", citation))
            for technique in observation["attack_techniques"]:
                source_rows.append(_citation_row(association["proposal_id"], association["observation_id"],
                                                 technique["technique_id"], technique["source"]))
    sheet("Sources", ["Proposal ID", "Role", "Document ID", "Locator", "Title", "Version", "Fingerprint", "Exact excerpt",
                      "Observation", "Source type", "Publisher", "Published on", "Source URL"], source_rows)
    sheet("Evidence requests", ["Proposal ID", "Risk ID", "Control", "Owner", "Reason", "Evidence IDs", "Review status",
                                "Observation", "Active revision", "Priority score", "Priority basis", "Source"], request_rows)
    sheet("Control evidence", ["Proposal ID", "Observation", "Risk ID", "Control ID", "Control", "Control owner", "As of",
                               "Freshness", "Effectiveness", "Selected evidence IDs", "Cited evidence IDs", "Reason"], control_rows)
    evidence_rows = [[item["id"], item["control_id"], item["collected_on"], item["valid_until"], item["status"], item["observation"]]
                     for item in comparison["company_context"]["evidence"]]
    sheet("Evidence records", ["Evidence ID", "Control ID", "Collected on", "Valid until", "Recorded status", "Observation"], evidence_rows)
    sheet("Observation links", ["Observation", "Proposal ID", "Classification", "Canonical classification", "Duplicate of",
                                "Risk ID", "Baseline risk ID", "Active revision", "Review status", "Source", "Fingerprint"], observation_rows)
    sheet("Revision history", ["Proposal ID", "Observation", "Revision ID", "Previous revision ID", "Analyst", "Revised at",
                               "Revision rationale", "Classification", *RATING_COLUMNS,
                               *[f"{key.title()} rationale" for key in PERSPECTIVES]], revision_rows)
    sheet("Review history", ["Sequence", "Review ID", "Proposal ID", "Observation", "Revision ID", "Decision", "Previous status",
                             "Analyst", "Reviewed at", "Decision rationale"], sorted(review_rows, key=lambda row: row[0]))
    workbook.save(path)


def _md(value: object) -> str:
    # Keep untrusted text as literal visible content, including source quotations.
    text = " ".join(str(value).split())
    return re.sub(r"([\\`*_{}\[\]()#!|~])", r"\\\1", html.escape(text, quote=False))


def _score(rating: dict | None) -> str:
    return f"{rating['score']} ({_md(rating['label'])})" if rating else "Unscored"


def _write_briefing(comparison: dict, path: Path) -> None:
    context = comparison["company_context"]
    reviewed = {risk["id"]: risk for risk in comparison["reviewed_register"]}
    proposals = comparison["proposals"]
    summary = _summary(comparison)
    lines = [f"# {_md(context['company']['name'])} — Risk assessment briefing", "",
             f"Assessment {_md(comparison['assessment_id'])} · Baseline {comparison['baseline_date']} · Assessment {comparison['assessment_date']}", "",
             "Synthetic demonstration." if comparison["fictional"] else "Local assessment. Review before sharing.", "",
             "## Executive summary", "",
             f"{summary['baseline']} baseline risks and {summary['reviewed']} reviewed register risks. "
             f"{summary['observations']} observations yielded {summary['findings']} canonical findings. "
             f"Duplicate associations — {summary['duplicates']}.", "",
             f"Active versions — {summary['statuses']['pending']} pending, {summary['statuses']['accepted']} accepted, "
             f"{summary['statuses']['rejected']} rejected. {summary['scored']} scored and {summary['unscored']} unscored findings.", "",
             f"Classification totals — update candidate {summary['classes']['update_candidate']}, "
             f"new risk candidate {summary['classes']['new_risk_candidate']}, unchanged {summary['classes']['unchanged']}, "
             f"review required {summary['classes']['review_required']}, no known exposure {summary['classes']['no_known_exposure']}.", "",
             f"{summary['requests']} evidence request records across the canonical findings. "
             "Requests may concern the same control in multiple findings.", "",
             f"Risk appetite — {_md(context['risk_methodology']['risk_appetite'])}", "",
             "Active draft ratings are analyst estimates. The reviewed register reflects accepted versions and retained baseline risks. "
             "Target ratings depend on verified treatment. Analyst decisions require separate management treatment and risk acceptance as appropriate.", "",
             "### Residual risk profile", "",
             "| Band | Baseline risks | Scored active findings | Reviewed risks |",
             "| --- | ---: | ---: | ---: |"]
    lines.extend(f"| {_md(band)} | {baseline} | {drafts} | {accepted} |"
                 for band, baseline, drafts, accepted in summary["distribution"])
    lines.extend(["", "Each column counts its own population. Active findings can share a risk ID, and unscored findings are excluded from the scored active column.", "",
                  "## Baseline and reassessment comparison", "",
                  "Rows are ordered by active residual score, using the baseline residual score for unscored linked findings. "
                  "Baseline risks without new findings are also listed. A dash indicates an absent rating or decision.", "",
                  "| Risk / observation | Owner | Classification / active decision | Baseline residual | Original draft residual | Active residual | Reviewed residual | Active target |",
                  "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"])
    for row in _comparison_rows(comparison):
        risk = _md(row["Risk"])
        if row["Observation"]:
            risk += f" ({_md(row['Observation'])})"
        else:
            risk += f" ({_md(row['Risk ID'])})"
        status = _md(row["Classification"].replace("_", " "))
        if row["Review status"]:
            status += f" / {_md(row['Review status'])}"
        values = [risk, _md(row["Owner"] or "Unassigned"), status,
                  *[str(row[key]) if row[key] is not None else "—" for key in
                    ("Baseline residual score", "Original draft residual score", "Active residual score",
                     "Reviewed residual score", "Active target score")]]
        lines.append("| " + " | ".join(values) + " |")
    duplicates = [f"{_md(item['observation_id'])} → {_md(item['duplicate_of'])}"
                  for item in comparison["observations"] if item["duplicate_of"]]
    if duplicates:
        lines.extend(["", "Duplicate observation associations — " + ", ".join(duplicates) + "."])
    lines.extend(["", "## Findings and management actions", ""])
    for proposal in sorted(proposals, key=_priority, reverse=True):
        observation = proposal["observation"]
        baseline = proposal["baseline_risk"]
        active = _estimates(proposal)
        accepted = reviewed.get(proposal["risk_id"])
        lines.extend([
            f"### {_md(observation['id'])} — {_md(proposal['risk_name'])}", "",
            f"- Classification {_md(proposal['classification'].replace('_', ' '))} · Active review {_md(proposal['review_status'])}",
            f"- Priority {_priority(proposal) or 'Unscored'} · {_md(_priority_basis(proposal))}",
            f"- Risk owner {_md(proposal['owner_role'] or 'Unassigned')}",
            f"- Source {_md(_source_label(observation['source']))} · {_md(observation['source']['title'])}",
            f"- Evidence {_md(', '.join(observation['evidence_ids']) or 'None cited')}",
            f"- Business consequence — {_md(observation['business_consequence'])}",
            f"- Assessment reason — {_md(proposal['reason'])}",
        ])
        for perspective in PERSPECTIVES:
            old = baseline[f"{perspective}_rating"] if baseline else None
            draft = active[perspective] if active else None
            current = accepted[f"{perspective}_rating"] if accepted else None
            baseline_score = _score(old) if baseline else "No baseline"
            reviewed_score = _score(current) if accepted else "No register entry"
            lines.append(f"- {perspective.title()} — baseline {baseline_score} · active draft {_score(draft)} · reviewed {reviewed_score}")
        if accepted and accepted["reviewed_proposal_id"]:
            version = accepted["reviewed_revision_id"] or "original draft"
            lines.append(f"- Reviewed register version — {_md(accepted['reviewed_proposal_id'])} / {_md(version)}")
        elif accepted:
            lines.append("- Reviewed register retains the baseline.")
        estimates = observation["ratings"]
        if estimates:
            lines.extend(f"- {perspective.title()} rationale — {_md(estimates[perspective]['rationale'])}"
                         for perspective in PERSPECTIVES)
        for field in ("assumptions", "uncertainties"):
            lines.extend(f"- {field.title()} — {_md(item)}" for item in observation[field])
        lines.extend(f"- Review required — {_md(reason)}" for reason in proposal["review_reasons"])
        for item in proposal["evidence_requests"]:
            control = _md(item["control_id"] or "Unmapped control")
            evidence_ids = _md(", ".join(item["evidence_ids"]) or "None selected")
            lines.append(f"- Evidence request {control} — {_md(item['reason'])} "
                         f"({_md(item['owner_role'] or 'Unassigned')}). Evidence {evidence_ids}.")
        treatment = observation["treatment"]
        if treatment:
            lines.append(f"- Proposed treatment ({_md(treatment['option'])}) — {_md(treatment['action'])} ({_md(treatment['owner_role'])})")
        if proposal["review_history"]:
            events = [event for event in proposal["review_history"] if event["revision_id"] == proposal["active_revision_id"]]
            if events:
                event = events[-1]
                lines.append(f"- Latest active-version decision — {_md(event['decision'])} by {_md(event['analyst'])}. {_md(event['rationale'])}")
        lines.append("")
    lines.extend(["## Traceability", "",
                  "See the workbook and comparison.json for the complete original and active draft ratings, source excerpts, "
                  "company evidence, duplicate associations and revision/review history. The workbook treatment plan lists "
                  "proposed actions and their responsible owners. Evidence requests retain the control, reason and cited evidence IDs."])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def export_report(repository: Repository, assessment_id: str, output_dir: str | Path = "outputs") -> dict:
    """Export JSON, Excel and Markdown from a single read snapshot into a new local directory."""
    comparison = compare_assessment(repository, assessment_id)
    try:
        from openpyxl import Workbook
    except ImportError:
        raise ValidationError("Excel export requires OpenPyXL; install the reports extra") from None
    bundle = None
    try:
        parent = Path(output_dir).expanduser()
        parent.mkdir(parents=True, exist_ok=True)
        bundle = parent / Path(tempfile.mkdtemp(prefix="assessment-", dir=parent)).name
        artifacts = {"comparison": bundle / "comparison.json", "workbook": bundle / "risk_register.xlsx",
                     "briefing": bundle / "briefing.md"}
        artifacts["comparison"].write_text(json.dumps(comparison, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _write_workbook(comparison, artifacts["workbook"], Workbook())
        _write_briefing(comparison, artifacts["briefing"])
    except BaseException as error:
        if bundle is not None:
            shutil.rmtree(bundle)
        if isinstance(error, (OSError, UnicodeError, ValueError)):
            raise ValidationError("Could not write report bundle. Check the output directory and report data.") from None
        raise
    return {"status": "exported", "assessment_id": assessment_id, "fictional": comparison["fictional"],
            "artifacts": {key: str(path) for key, path in artifacts.items()}}

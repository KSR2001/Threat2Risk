"""Streamlit analyst workspace for the local Threat2Risk repository."""

import hashlib
import os
import sqlite3
from collections import Counter
from dataclasses import asdict

import altair as alt
import pandas as pd
import streamlit as st

from threat2risk._validation import ValidationError
from threat2risk.assessment_store import compare_assessment, list_assessments
from threat2risk.demo import DEMO_ASSESSMENT, load_demo
from threat2risk.persistence import DEFAULT_DATABASE, Repository, initialize
from threat2risk.retrieval import SearchFilters, search, verify_source
from threat2risk.revisions import revise
from threat2risk.review import review
from threat2risk.risk import calculate_rating, parse_methodology

PERSPECTIVES = ("inherent", "current", "target")
CLASS_LABELS = {
    "new_risk_candidate": "New candidate", "update_candidate": "Update candidate",
    "unchanged": "Unchanged", "review_required": "Review required",
    "no_known_exposure": "No known exposure", "duplicate": "Duplicate",
}


def short_risk_id(risk_id: str | None) -> str:
    if risk_id is None:
        return "No risk ID"
    return risk_id if len(risk_id) <= 16 else f"{risk_id[:14]}…"


def label(value: str) -> str:
    return CLASS_LABELS.get(value, value.replace("_", " ").capitalize())


def rating_text(rating: dict | None) -> str:
    return f"{rating['score']} · {rating['label']} ({rating['likelihood']} × {rating['impact']})" if rating else "—"


def _proposed(proposal: dict, perspective: str = "current") -> dict | None:
    ratings = proposal["observation"]["ratings"]
    return ratings[perspective]["rating"] if ratings else None


def _baseline(proposal: dict, perspective: str = "current") -> dict | None:
    baseline = proposal["baseline_risk"]
    return baseline[f"{perspective}_rating"] if baseline else None


def _priority(proposal: dict) -> int:
    rating = _proposed(proposal) or _baseline(proposal)
    return rating["score"] if rating else 0


def priority_rows(comparison: dict) -> list[dict]:
    rows = []
    for proposal in sorted(comparison["proposals"], key=_priority, reverse=True):
        original, draft = _baseline(proposal), _proposed(proposal)
        rows.append({
            "Observation": proposal["observation"]["id"],
            "Risk": proposal["risk_name"],
            "Classification": label(proposal["classification"]),
            "Baseline residual": original["score"] if original else None,
            "Draft residual": draft["score"] if draft else None,
            "Rating": draft["label"] if draft else "Unscored",
            "Change": draft["score"] - original["score"] if draft and original else None,
            "Owner": proposal["owner_role"],
            "Review": label(proposal["review_status"]),
        })
    return rows


def heatmap_cells(methodology: dict, risks: list[tuple[str, dict]]) -> list[dict]:
    matrix = parse_methodology(methodology)
    cells = []
    for likelihood in range(1, 6):
        for impact in range(1, 6):
            rating = calculate_rating(likelihood, impact, matrix)
            names = [name for name, value in risks
                     if value["likelihood"] == likelihood and value["impact"] == impact]
            cells.append({"Likelihood": likelihood, "Impact": impact, "Score": rating.score,
                          "Band": rating.label, "Count": len(names), "Risks": ", ".join(names) or "None"})
    return cells


def _heatmap(methodology: dict, risks: list[tuple[str, dict]], title: str) -> None:
    data = pd.DataFrame(heatmap_cells(methodology, risks))
    bands = [band["label"] for band in sorted(methodology["ratings"], key=lambda item: item["min"])]
    palette = ["#d7eadf", "#f6e8aa", "#f7bd83", "#e99599"]
    colors = [palette[round(index * 3 / max(1, len(bands) - 1))] for index in range(len(bands))]
    base = alt.Chart(data).encode(
        x=alt.X("Impact:O", sort=[1, 2, 3, 4, 5], axis=alt.Axis(labelAngle=0)),
        y=alt.Y("Likelihood:O", sort=[5, 4, 3, 2, 1], axis=alt.Axis(labelOverlap=False)),
        tooltip=["Likelihood", "Impact", "Score", "Band", "Count", "Risks"],
    )
    grid = base.mark_rect(stroke="#ffffff", strokeWidth=2).encode(
        color=alt.Color("Band:N", scale=alt.Scale(domain=bands, range=colors), legend=alt.Legend(orient="bottom")),
    )
    numbers = base.mark_text(fontSize=16, fontWeight="bold", color="#1f2937").encode(text="Count:Q")
    st.altair_chart((grid + numbers).properties(title=title, height=265), width="stretch", height=330)


def _overview(comparison: dict) -> None:
    proposals = comparison["proposals"]
    counts = Counter(item["review_status"] for item in proposals)
    metrics = st.columns(4)
    metrics[0].metric("Baseline risks", len(comparison["baseline_risks"]), border=True)
    metrics[1].metric("Canonical findings", len(proposals), border=True)
    metrics[2].metric("Pending review", counts["pending"], border=True)
    metrics[3].metric("Reviewed register", len(comparison["reviewed_register"]), border=True)
    st.subheader("Residual risk heatmaps")
    st.caption("Each cell counts risks or scored proposals at that likelihood and impact. Hover to inspect the configured rating band and risk names.")
    methodology = comparison["company_context"]["risk_methodology"]
    baseline = [(risk["name"], risk["current_rating"]) for risk in comparison["baseline_risks"]]
    drafts = [(item["risk_name"], _proposed(item)) for item in proposals if _proposed(item)]
    reviewed = [(risk["name"], risk["current_rating"]) for risk in comparison["reviewed_register"]]
    left, right = st.columns(2)
    with left:
        _heatmap(methodology, baseline, "Original baseline")
    with right:
        _heatmap(methodology, drafts, "Scored active drafts")
    st.caption(f"{len(proposals) - len(drafts)} findings have no draft residual rating, including no-known-exposure conclusions.")
    with st.expander("Current reviewed register heatmap"):
        _heatmap(methodology, reviewed, "Accepted register projection")
    st.subheader("Prioritize findings")
    st.caption("Sorted by draft residual score where available, then baseline residual score for unscored findings.")
    st.dataframe(pd.DataFrame(priority_rows(comparison)), hide_index=True, width="stretch",
                 column_config={"Baseline residual": st.column_config.NumberColumn(format="%d"),
                                "Draft residual": st.column_config.NumberColumn(format="%d"),
                                "Change": st.column_config.NumberColumn(format="%+d")})
    unresolved = [item for item in proposals if item["classification"] == "review_required"]
    if unresolved:
        st.subheader("Unresolved review requirements")
        for item in unresolved:
            st.text(f"{item['observation']['id']} · {item['risk_name']}")
            for reason in item["review_reasons"]:
                st.text(f"• {reason}")


def _source_reference(repository: Repository, reference: dict) -> None:
    st.text(reference["title"])
    locator = f"Page {reference['page']}" if reference["page"] is not None else f"Section {reference['section']}"
    st.text(f"{locator} · {reference['source_type']}")
    st.text(f"Document ID {reference['document_id']}")
    st.text(f"SHA-256 {reference['fingerprint']}")
    st.text(reference["excerpt"])
    try:
        verified = verify_source(repository, reference["document_id"], page=reference["page"],
                                 section=reference["section"], excerpt=reference["excerpt"])
        if verified.fingerprint != reference["fingerprint"]:
            raise ValidationError("Stored source fingerprint differs from the original citation")
        st.success("Exact excerpt verified against the indexed source.")
        full = verify_source(repository, reference["document_id"], page=reference["page"], section=reference["section"])
        with st.expander("Read full indexed locator"):
            st.text(full.excerpt)
    except ValidationError as error:
        st.error(str(error))


def _rating_comparison(proposal: dict, comparison: dict) -> None:
    reviewed = next((risk for risk in comparison["reviewed_register"] if risk["id"] == proposal["risk_id"]), None)
    original = proposal["original_draft"]
    rows = [{"Perspective": perspective.title(), "Baseline": rating_text(_baseline(proposal, perspective)),
             "Original draft": rating_text(_proposed(original, perspective)),
             "Active draft": rating_text(_proposed(proposal, perspective)),
             "Reviewed register": rating_text(reviewed[f"{perspective}_rating"] if reviewed else None)}
            for perspective in PERSPECTIVES]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    estimates = proposal["observation"]["ratings"]
    if estimates:
        for perspective in PERSPECTIVES:
            st.text(f"{perspective.title()} rationale")
            st.text(estimates[perspective]["rationale"])


def _revision_form(repository: Repository, proposal: dict, methodology: dict) -> None:
    if not proposal["risk_id"] or not proposal["asset_ids"]:
        st.info("This finding has no mapped risk for rating revision.")
        return
    revision_id = proposal["active_revision_id"]
    key = f"{_database_namespace()}-{proposal['proposal_id']}-{revision_id or 'original'}"
    ratings = proposal["observation"]["ratings"] or {}
    with st.expander("Revise ratings and rationale"):
        st.caption("A saved revision is pending review. Previously accepted ratings remain in the reviewed register while the new revision is pending or rejected.")
        with st.popover("Scoring criteria"):
            for field in ("likelihood_criteria", "impact_criteria"):
                st.write(field.replace("_", " ").capitalize())
                for level, criterion in sorted(methodology[field].items(), key=lambda item: int(item[0])):
                    st.text(f"{level}. {criterion}")
        with st.form(f"revision-{key}"):
            values = {}
            for perspective in PERSPECTIVES:
                estimate = ratings.get(perspective, {})
                old = estimate.get("rating", {})
                st.markdown(f"**{perspective.title()}**")
                a, b = st.columns(2)
                likelihood = a.selectbox(f"{perspective.title()} likelihood", range(1, 6),
                                         index=old["likelihood"] - 1 if old else None,
                                         key=f"{key}-{perspective}-likelihood")
                impact = b.selectbox(f"{perspective.title()} impact", range(1, 6),
                                     index=old["impact"] - 1 if old else None,
                                     key=f"{key}-{perspective}-impact")
                rationale = st.text_area(f"{perspective.title()} rationale", value=estimate.get("rationale", ""),
                                         key=f"{key}-{perspective}-rationale")
                values[perspective] = {"likelihood": likelihood, "impact": impact, "rationale": rationale}
            analyst = st.text_input("Revision analyst", key=f"{key}-revision-analyst")
            reason = st.text_area("Reason for revision", key=f"{key}-revision-reason")
            if st.form_submit_button("Save pending revision", key="save-revision"):
                try:
                    revise(proposal["proposal_id"], values, analyst, reason, repository,
                           expected_revision_id=revision_id)
                except ValidationError as error:
                    st.error(str(error))
                else:
                    st.session_state["notice"] = "Revision saved. Review the revised draft before accepting it."
                    st.rerun()


def _review_form(repository: Repository, proposal: dict) -> None:
    revision_id = proposal["active_revision_id"]
    key = f"{_database_namespace()}-{proposal['proposal_id']}-{revision_id or 'original'}"
    choices = ("reject",) if proposal["classification"] == "review_required" else ("accept", "reject")
    st.subheader("Record analyst decision")
    if len(choices) == 1:
        st.warning("Unresolved requirements block acceptance of this version. Record rejection or address the requirements in a revised draft.")
    with st.form(f"review-{key}"):
        decision = st.selectbox("Decision", choices, index=None, format_func=str.capitalize, key=f"{key}-decision")
        analyst = st.text_input("Review analyst", key=f"{key}-review-analyst")
        rationale = st.text_area("Decision rationale", key=f"{key}-review-rationale")
        if st.form_submit_button("Save review decision", type="primary", key="save-review"):
            try:
                result = review(proposal["proposal_id"], decision, analyst, rationale, repository,
                                expected_revision_id=revision_id)
            except ValidationError as error:
                st.error(str(error))
            else:
                st.session_state["notice"] = f"Review decision saved · {label(result['review_status'])}."
                st.rerun()


def _analyst_review(repository: Repository, comparison: dict) -> None:
    st.subheader("Analyst review")
    proposals = sorted(comparison["proposals"], key=_priority, reverse=True)
    options = {item["proposal_id"]: item for item in proposals}
    labels = {key: f"{item['observation']['id']} · {item['risk_name']} · {label(item['review_status'])}"
              for key, item in options.items()}
    selection_key = f"finding-selection-{_database_namespace()}-{comparison['assessment_id']}"
    previous = st.session_state.get(selection_key)
    index = tuple(options).index(previous) if previous in options else 0
    # Streamlit may retain a selected option's old formatted label when its key
    # is unchanged. Refresh the widget when the displayed choices change, while
    # restoring the selected proposal by its stable ID.
    labels_fingerprint = hashlib.sha256(repr(tuple(labels.items())).encode()).hexdigest()[:16]
    selected = st.selectbox("Select finding", tuple(options), index=index, format_func=labels.__getitem__,
                            key=f"{selection_key}-{labels_fingerprint}")
    if selected is None:
        st.info("No canonical proposal is available.")
        return
    st.session_state[selection_key] = selected
    proposal = options[selected]
    observation = proposal["observation"]
    st.subheader(proposal["risk_name"])
    st.caption(f"{short_risk_id(proposal['risk_id'])} · {label(proposal['classification'])} · {label(proposal['review_status'])} · "
               f"Revision {len(proposal['revision_history'])} ({'active revision' if proposal['active_revision_id'] else 'original draft'})")
    st.text(proposal["reason"])
    st.text(f"Risk owner: {proposal['owner_role'] or 'Unassigned'}")
    _rating_comparison(proposal, comparison)
    aliases = [item["observation_id"] for item in comparison["observations"]
               if item["proposal_id"] == selected and item["duplicate_of"]]
    if aliases:
        st.caption(f"Linked duplicate observations: {', '.join(aliases)}")
    for reason in proposal["review_reasons"]:
        st.warning(reason)
    evidence_tab, mapping_tab, history_tab = st.tabs(["Citations and evidence", "Risk context", "History"])
    with evidence_tab:
        st.markdown("**Threat source**")
        _source_reference(repository, observation["source"])
        for technique in observation["attack_techniques"]:
            with st.expander(f"Technique {technique['technique_id']}"):
                st.text(technique["rationale"])
                _source_reference(repository, technique["source"])
        st.markdown("**Control assessments**")
        st.dataframe(pd.DataFrame([{"Control": item["control_id"], "As of": item["as_of"],
                                    "Freshness": item["freshness"], "Effectiveness": item["effectiveness"],
                                    "Evidence": ", ".join(record["id"] for record in item["evidence"]),
                                    "Reason": item["reason"]}
                                   for item in proposal["control_assessments"]]), hide_index=True, width="stretch")
        cited = {item["id"]: item for item in proposal["cited_evidence"]}
        selected = {record["id"]: record for item in proposal["control_assessments"] for record in item["evidence"]}
        for evidence_id, item in (cited | selected).items():
            role = "Cited and selected" if evidence_id in cited and evidence_id in selected else (
                "Cited in observation" if evidence_id in cited else "Selected by dated control assessment"
            )
            with st.expander(f"{evidence_id} · {item['control_id']} · {item['status']}"):
                st.caption(role)
                st.text(f"Collected {item['collected_on']} · valid until {item['valid_until']}")
                st.text(item["observation"])
    with mapping_tab:
        for title, field in (("Threat behavior", "behavior"), ("Affected technology", "affected_technology"),
                             ("Mapping rationale", "mapping_rationale"), ("Business consequence", "business_consequence")):
            st.markdown(f"**{title}**")
            st.text(observation[field])
        st.text(f"Assets: {', '.join(proposal['asset_ids']) or 'None'}")
        st.text(f"Controls: {', '.join(proposal['control_ids']) or 'None'}")
        for field in ("assumptions", "uncertainties"):
            st.markdown(f"**{field.title()}**")
            for value in observation[field]:
                st.text(value)
        st.markdown("**Proposed treatment**")
        if observation["treatment"]:
            treatment = observation["treatment"]
            st.text(f"{treatment['option'].title()} · {treatment['owner_role']}")
            st.text(treatment["action"])
        else:
            st.caption("No treatment provided.")
    with history_tab:
        st.markdown("**Rating revisions**")
        with st.expander("Original draft ratings and rationale"):
            estimates = proposal["original_draft"]["observation"]["ratings"]
            if estimates is None:
                st.caption("The original draft was unscored.")
            else:
                for perspective in PERSPECTIVES:
                    estimate = estimates[perspective]
                    st.text(f"{perspective.title()} · {rating_text(estimate['rating'])}")
                    st.text(estimate["rationale"])
        if not proposal["revision_history"]:
            st.caption("No revisions recorded.")
        for number, item in enumerate(proposal["revision_history"], 1):
            with st.expander(f"Revision {number} · {item['revised_at']}"):
                st.text(item["analyst"])
                st.text(item["rationale"])
                for perspective in PERSPECTIVES:
                    estimate = item["payload"]["observation"]["ratings"][perspective]
                    st.text(f"{perspective.title()} · {rating_text(estimate['rating'])}")
                    st.text(estimate["rationale"])
        st.markdown("**Analyst decisions**")
        versions = {item["revision_id"]: f"Revision {idx}" for idx, item in enumerate(proposal["revision_history"], 1)}
        if not proposal["review_history"]:
            st.caption("No decision recorded.")
        for event in reversed(proposal["review_history"]):
            st.text(f"{event['decision'].title()} · {versions.get(event['revision_id'], 'Original draft')} · {event['reviewed_at']}")
            st.text(event["analyst"])
            st.text(event["rationale"])
    _revision_form(repository, proposal, comparison["company_context"]["risk_methodology"])
    _review_form(repository, proposal)


def _company(comparison: dict) -> None:
    context = comparison["company_context"]
    company = context["company"]
    st.subheader("Company profile")
    left, right = st.columns(2)
    left.metric("Employees", company["employees"], border=True)
    right.metric("Illustrative annual revenue", f"€{company['annual_revenue_eur']:,}", border=True)
    st.text(f"{company['industry']} · {company['country']}")
    st.text("Business priorities")
    for priority in company["business_priorities"]:
        st.text(f"• {priority}")
    st.dataframe(pd.DataFrame(company["sites"]), hide_index=True, width="stretch")
    st.subheader("Asset inventory")
    st.dataframe(pd.DataFrame(context["assets"]), hide_index=True, width="stretch")
    st.subheader("Control register")
    st.dataframe(pd.DataFrame(context["controls"]), hide_index=True, width="stretch")
    st.subheader("Evidence records")
    st.dataframe(pd.DataFrame(context["evidence"]), hide_index=True, width="stretch")
    with st.expander("Risk appetite and methodology"):
        st.text(context["risk_methodology"]["risk_appetite"])
        st.text(context["risk_methodology"]["scoring_note"])
        st.dataframe(pd.DataFrame(context["risk_methodology"]["ratings"]), hide_index=True, width="stretch")


def _documents(repository: Repository) -> None:
    st.subheader("Threat documents and reference sources")
    documents = repository.list_documents()
    st.dataframe(pd.DataFrame([asdict(doc) for doc in documents]), hide_index=True, width="stretch",
                 column_order=["title", "source_type", "publisher", "version", "published_on", "status", "indexed_locators", "total_locators", "permission"])
    st.subheader("Search the source index")
    namespace = _database_namespace()
    query = st.text_input("Search terms", placeholder="identity compromise", key=f"source-query-{namespace}")
    a, b = st.columns(2)
    types = sorted({doc.source_type for doc in documents})
    source_type = a.selectbox("Source type filter", [None, *types], format_func=lambda x: x or "All source types", key=f"source-type-{namespace}")
    title = b.text_input("Title filter", placeholder="Optional title substring", key=f"source-title-{namespace}")
    if query.strip():
        results = search(query, SearchFilters(source_type=source_type, title=title or None), repository)
        if results:
            index = st.selectbox("Source matches", range(len(results)), format_func=lambda idx: (
                f"{results[idx].title} · {results[idx].page or results[idx].section}"
            ), key=f"source-match-{namespace}")
            _source_reference(repository, asdict(results[index]))
        else:
            st.info("No matching indexed passages.")


def _treatments(comparison: dict) -> None:
    st.subheader("Treatment actions")
    rows = []
    requests = []
    for proposal in sorted(comparison["proposals"], key=_priority, reverse=True):
        treatment = proposal["observation"]["treatment"]
        rating = _proposed(proposal)
        if treatment:
            rows.append({"Observation": proposal["observation"]["id"], "Risk": proposal["risk_name"],
                         "Draft score": rating["score"] if rating else None, "Option": treatment["option"],
                         "Action": treatment["action"], "Owner": treatment["owner_role"], "Review": label(proposal["review_status"])})
        for request in proposal["evidence_requests"]:
            requests.append({"Observation": proposal["observation"]["id"], "Control": request["control_id"],
                             "Owner": request["owner_role"], "Evidence": ", ".join(request["evidence_ids"]),
                             "Requirement": request["reason"]})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.subheader("Evidence requests")
    st.dataframe(pd.DataFrame(requests), hide_index=True, width="stretch")
    st.caption("Treatment actions and target ratings are proposals for analyst and management consideration.")


def _database_namespace() -> str:
    return hashlib.sha256(st.session_state["active_db"].encode()).hexdigest()[:16]


def main() -> None:
    st.set_page_config(page_title="Threat2Risk | Analyst workspace", layout="wide")
    st.sidebar.title("Threat2Risk")
    st.sidebar.caption("Local cybersecurity risk workbench")
    if "active_db" not in st.session_state:
        st.session_state["active_db"] = os.environ.get("THREAT2RISK_DB", str(DEFAULT_DATABASE))
    with st.sidebar.form("database"):
        db = st.text_input("SQLite database", value=st.session_state["active_db"], key="database-path")
        if st.form_submit_button("Open database") and db.strip():
            st.session_state["active_db"] = db.strip()
    try:
        with initialize(st.session_state["active_db"]) as repository:
            if st.sidebar.button("Load synthetic demo", key="load-demo"):
                try:
                    result = load_demo(repository)
                except ValidationError as error:
                    st.sidebar.error(str(error))
                else:
                    st.sidebar.success(f"Demo ready · {len(result['results'])} observations")
            assessments = list_assessments(repository)
            if not assessments:
                st.title("Analyst workspace")
                st.info("Load the synthetic demo or open a database containing an assessment.")
                return
            by_id = {item["assessment_id"]: item for item in assessments}
            ids = tuple(by_id)
            selected = st.sidebar.selectbox("Assessment", ids, index=ids.index(DEMO_ASSESSMENT) if DEMO_ASSESSMENT in ids else len(ids) - 1,
                                            format_func=lambda key: f"{key} · {by_id[key]['company_id']}", key=f"assessment-{_database_namespace()}")
            comparison = compare_assessment(repository, selected)
            context = comparison["company_context"]
            st.title(context["company"]["name"])
            st.caption(f"{'Synthetic demo' if comparison['fictional'] else 'Local assessment'} · Baseline {comparison['baseline_date']} · Assessment {comparison['assessment_date']}")
            if "notice" in st.session_state:
                st.success(st.session_state.pop("notice"))
            view = st.sidebar.radio("Workspace", ("Risk overview", "Analyst review", "Company profile", "Threat documents", "Treatment actions"), key="workspace")
            if view == "Risk overview":
                _overview(comparison)
            elif view == "Analyst review":
                _analyst_review(repository, comparison)
            elif view == "Company profile":
                _company(comparison)
            elif view == "Threat documents":
                _documents(repository)
            else:
                _treatments(comparison)
    except ValidationError as error:
        st.error(str(error))
    except sqlite3.Error:
        st.error("Could not access the local repository. Check the database and retry.")


if __name__ == "__main__":
    main()

"""Cyber-analysis crew: Cleaner -> Correlator -> Detector -> Explainer -> Corresponder."""
import os

from crewai import Agent, Crew, LLM, Process, Task

from tools import (clean_data, correlate_events, detect_threats, profile_data,
                   write_incident_report)

llm = LLM(model=os.environ.get("CREW_MODEL", "ollama/qwen2.5:3b"),
          base_url=os.environ.get("OLLAMA_HOST", "http://localhost:11434"),
          temperature=0.1,
          # a CPU-bound local model can generate for well over LiteLLM's 600s default
          timeout=3600)

cleaner = Agent(
    role="IDS Data Cleaner",
    goal="Turn a raw IDS capture into a smaller, balanced training set that still "
         "contains every attack type.",
    backstory="A data engineer who has seen enough network captures to know that "
              "most rows are redundant and most columns are noise.",
    tools=[profile_data, clean_data], llm=llm,
    allow_delegation=False, max_iter=5, verbose=True)

correlator = Agent(
    role="Event Correlator",
    goal="Find attack chains by correlating flows across source host, target and time.",
    backstory="An analyst who reads traffic in bursts rather than single flows, and "
              "knows a port scan from a flood at a glance.",
    tools=[correlate_events], llm=llm,
    allow_delegation=False, max_iter=5, verbose=True)

detector = Agent(
    role="Threat Detector",
    goal="Decide which flows are attacks and what kind, using the trained model.",
    backstory="Runs the RandomForest classifier trained in part 1 of this project and "
              "trusts its probabilities more than any hunch.",
    tools=[detect_threats], llm=llm,
    allow_delegation=False, max_iter=5, verbose=True)

explainer = Agent(
    role="Detection Explainer",
    goal="Explain in plain language what the detections mean for the defenders.",
    backstory="Translates classifier output into sentences a duty officer can act on "
              "without knowing what a RandomForest is.",
    llm=llm, allow_delegation=False, max_iter=3, verbose=True)

corresponder = Agent(
    role="Incident Corresponder",
    goal="Produce the written incident report with evidence behind every claim.",
    backstory="Writes the incident cards that go to the customer, and never states "
              "anything the evidence does not support.",
    tools=[write_incident_report], llm=llm,
    allow_delegation=False, max_iter=4, verbose=True)

clean_task = Task(
    description=(
        "Profile the raw IDS capture with profile_data. Read the result and decide:\n"
        "1. a cap_per_class that cuts the dataset to roughly 200k-600k rows while "
        "leaving rare attack types intact;\n"
        "2. which columns to drop - constant columns carry no signal, and the "
        "identifier columns listed in the profile must not be used for training.\n"
        "Then call clean_data once with those two arguments. "
        "State the numbers you chose and why in one short paragraph."),
    expected_output="The clean_data JSON result, followed by a short justification of "
                    "the cap and the dropped columns.",
    agent=cleaner)

correlate_task = Task(
    description=(
        "Using the cleaned dataset, call correlate_events with a time window between "
        "1 and 10 minutes and top_n of 15. Study the returned groups and name the "
        "attack chains you can see: which source host attacked which target, in what "
        "window, and whether the pattern looks like a port scan (many distinct ports), "
        "a flood (huge flow count on few ports) or a brute-force attempt."),
    expected_output="A short list of the attack chains found, each with source IP, "
                    "target IP, time window and the pattern it matches.",
    agent=correlator, context=[clean_task])

detect_task = Task(
    description=(
        "Call detect_threats with top_n of 10 to score every cleaned flow with the "
        "trained model. Report how many flows were flagged, how far the model agrees "
        "with the dataset's own labels, and list the detected threats with attacker, "
        "victim, attack family and confidence. Flag any detection whose confidence is "
        "low or whose labelled subtypes disagree with the predicted family."),
    expected_output="The detection totals, the model's agreement score, and the list of "
                    "detected threats with their confidence.",
    agent=detector, context=[correlate_task])

explain_task = Task(
    description=(
        "Explain the detections to a defender who is not a data scientist. For each "
        "distinct attack family found, write two or three sentences covering what the "
        "attack does, what the evidence shows (flow counts, port spread, duration) and "
        "how much the confidence score should be trusted. No essays."),
    expected_output="A few short paragraphs, one per attack family, in plain language.",
    agent=explainer, context=[detect_task])

report_task = Task(
    description=(
        "Write the final incident report in markdown and save it with "
        "write_incident_report. It must contain: a summary of what happened; one "
        "incident card per attack family with WHO attacked, WHOM, WHEN (time window), "
        "WHAT method, and the evidence (flow counts, ports, confidence); and the "
        "explanations from the previous task. Every claim needs its evidence next to it. "
        "Keep it under 600 words - it is an incident card, not an essay."),
    expected_output="Confirmation that the report was written, plus the report text.",
    agent=corresponder, context=[detect_task, explain_task])

if __name__ == "__main__":
    crew = Crew(agents=[cleaner, correlator, detector, explainer, corresponder],
                tasks=[clean_task, correlate_task, detect_task, explain_task, report_task],
                process=Process.sequential, verbose=True)
    print(crew.kickoff())

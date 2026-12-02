"""Agents 1-2 of the cyber-analysis crew: Data Cleaner -> Correlator."""
import os

from crewai import Agent, Crew, LLM, Process, Task

from tools import clean_data, correlate_events, profile_data

llm = LLM(model=os.environ.get("CREW_MODEL", "ollama/qwen2.5:3b"),
          base_url=os.environ.get("OLLAMA_HOST", "http://localhost:11434"),
          temperature=0.1)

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

if __name__ == "__main__":
    crew = Crew(agents=[cleaner, correlator], tasks=[clean_task, correlate_task],
                process=Process.sequential, verbose=True)
    print(crew.kickoff())

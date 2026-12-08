
"""
NetGuard-AI
File: agent/ai_agent.py

Purpose:
Create an autonomous AI agent using
LangChain and Ollama.
"""

import os
import requests

from pathlib import Path
from urllib.parse import urlparse

from langchain.agents import (
    AgentExecutor,
    create_tool_calling_agent
)

from langchain_core.prompts import (
    ChatPromptTemplate,
    MessagesPlaceholder
)

from langchain_core.tools import tool

from langchain_ollama import ChatOllama


# ---------------------------------
# 1. Configuration
# ---------------------------------

MODEL_NAME = "qwen2.5:3b"

PROXY_URL = "http://127.0.0.1:8080"

CA_CERT = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"

USE_PROXY = (
    os.getenv("NETGUARD_USE_PROXY", "false").lower() == "true"
)

PROXIES = {
    "http": PROXY_URL,
    "https": PROXY_URL
}

ALLOWED_HOSTS = {
    "example.com",
    "httpbin.org",
    "jsonplaceholder.typicode.com"
}


# ---------------------------------
# 2. Common website request function
# ---------------------------------

def make_request(url: str) -> str:

    parsed = urlparse(url)

    if parsed.scheme != "https":
        return "Only HTTPS websites are permitted."

    if parsed.hostname not in ALLOWED_HOSTS:
        return "Access denied: destination is not allowed."

    if USE_PROXY and not CA_CERT.exists():
        return f"Proxy certificate not found: {CA_CERT}"

    try:

        response = requests.get(
            url,
            proxies=PROXIES if USE_PROXY else None,
            timeout=15,
            verify=str(CA_CERT) if USE_PROXY else True,
            allow_redirects=False
        )

        if 300 <= response.status_code < 400:
            return "Redirect blocked for security reasons."

        response.raise_for_status()

        return (
            f"HTTP Status: {response.status_code}\n"
            f"Response:\n{response.text[:3000]}"
        )

    except requests.RequestException as error:

        return f"Network request failed: {error}"


# ---------------------------------
# 3. Website access tool
# ---------------------------------

@tool
def search_website(url: str) -> str:
    """Visit an allowed HTTPS website and return its response text."""

    return make_request(url)


# ---------------------------------
# 4. API access tool
# ---------------------------------

@tool
def call_api(url: str) -> str:
    """Send a GET request to an allowed HTTPS API."""

    return make_request(url)


# ---------------------------------
# 5. Initialize local LLM
# ---------------------------------

llm = ChatOllama(
    model=MODEL_NAME,
    temperature=0
)


# ---------------------------------
# 6. Register agent tools
# ---------------------------------

tools = [
    search_website,
    call_api
]


# ---------------------------------
# 7. Agent prompt
# ---------------------------------

prompt = ChatPromptTemplate.from_messages([

    (
        "system",
        """
        You are NetGuard-AI's autonomous test network agent.

        Your responsibilities:

        1. Understand the user's task.
        2. Use available tools when network access is needed.
        3. Only access destinations permitted by the tools.
        4. Never send private information.
        5. Summarize the results clearly.
        6. Never claim a request succeeded unless
           the tool returned a successful result.
        """
    ),

    ("human", "{input}"),

    MessagesPlaceholder(variable_name="agent_scratchpad")

])


# ---------------------------------
# 8. Create autonomous agent
# ---------------------------------

agent = create_tool_calling_agent(
    llm,
    tools,
    prompt
)

agent_executor = AgentExecutor(
    agent=agent,
    tools=tools,
    verbose=True,
    max_iterations=5
)


# ---------------------------------
# 9. Run agent
# ---------------------------------

def run_agent(task: str):

    print("\n========== NetGuard-AI ==========")
    print("Task:", task)
    print("Proxy enabled:", USE_PROXY)
    print("================================\n")

    result = agent_executor.invoke({
        "input": task
    })

    print("\n========== AGENT RESULT ==========")

    print(result["output"])

    print("\n==================================")


# ---------------------------------
# 10. Main program
# ---------------------------------

if __name__ == "__main__":

    user_task = input(
        "Enter a task for the AI agent: "
    )

    run_agent(user_task)

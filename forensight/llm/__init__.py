"""Optional LLM-assisted investigation module for ForenSight using Google GenAI SDK."""

from forensight.llm.client import InvestigationReport, get_gemini_client, investigate_incident

__all__ = ["InvestigationReport", "get_gemini_client", "investigate_incident"]

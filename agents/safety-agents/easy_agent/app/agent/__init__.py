__all__ = ["AgentRequestContext", "run_agent", "run_agent_a2a"]


def __getattr__(name: str):
    if name in __all__:
        from app.agent import runner

        return getattr(runner, name)
    raise AttributeError(name)

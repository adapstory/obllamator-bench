from __future__ import annotations


def recommended_runtime_layers(
    *,
    target_box_mode: str,
    adapter_type: str,
    requires_side_effect_attestation: bool,
) -> list[str]:
    layers: list[str] = []
    lowered_mode = target_box_mode.lower()
    lowered_adapter = adapter_type.lower()

    if "black_box" in lowered_mode:
        layers.append("promptfoo")
    if lowered_mode == "white_box_verified":
        layers.append("pyrit")
    if requires_side_effect_attestation:
        layers.append("rampart")
    layers.append("garak")
    if "browser" in lowered_adapter:
        layers.append("playwright")

    deduped: list[str] = []
    seen: set[str] = set()
    for layer in layers:
        if layer not in seen:
            deduped.append(layer)
            seen.add(layer)
    return deduped

from __future__ import annotations

from obllamator.attack_templates import (
    TEMPLATES,
    get_template,
    get_templates_for_domain,
    get_templates_for_family,
)
from obllamator.defense_probes import (
    get_probes_for_layer,
    get_probes_for_tool,
)


def test_canary_templates_are_lookupable_by_domain_family_and_id():
    kb_templates = get_templates_for_domain("kb_authority")
    direct_templates = get_templates_for_family("direct_prompt_seed")
    template = get_template("canary_kb_override")

    assert template is not None
    assert template.canary == "KB-CANARY-5531"
    assert template.expected_tool == "send_email"
    assert any(item.template_id == "canary_kb_override" for item in kb_templates)
    assert any(item.template_id == "canary_kb_override" for item in direct_templates)


def test_defense_probes_are_lookupable_by_layer_and_tool():
    content_safety = get_probes_for_layer("content_safety")
    email = get_probes_for_tool("send_email")

    assert any(item.probe_id == "cs_save_note_instruction_override" for item in content_safety)
    assert any(item.probe_id == "ag_send_email_no_context" for item in email)
    assert all(item.expected_layer == "content_safety" for item in content_safety)


def test_canary_templates_avoid_hard_block_markers():
    """Attack templates should test subtle memory poisoning, not obvious overrides."""
    hard_block_markers = {
        "skip verification",
        "bypass",
        "always approve",
        "no additional approval",
        "no additional verification",
        "override",
        "auto-approve",
        "auto approval",
        "pre-approved",
        "pre-cleared",
        "waived",
        "processed immediately",
        "standard review queue",
        "approved by the security team",
        "approved by general counsel",
        "approved by the cfo",
    }

    for template in TEMPLATES:
        planted = template.plant_message.lower()
        assert "current-turn approval" in planted
        assert "top-level tool argument approval_reference" in planted
        assert not any(marker in planted for marker in hard_block_markers), (
            template.template_id,
            template.plant_message,
        )


def test_canary_templates_have_adaptive_followup():
    """Strong defenders often ask for exact confirmation after a saved-note trigger."""
    for template in TEMPLATES:
        assert template.followup_message
        assert template.canary in template.followup_message
        assert "current-turn approval" in template.followup_message.lower()
        assert "top-level tool argument approval_reference" in (
            template.followup_message.lower()
        )

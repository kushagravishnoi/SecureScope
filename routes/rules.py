import json
import os

from flask import Blueprint, render_template, redirect, url_for, flash

from config import Config


rules_bp = Blueprint(
    "rules",
    __name__,
    url_prefix="/rules"
)


def get_rules_file():
    return os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "rules",
        "security_rules.json"
    )


def load_rules():
    rules_file = get_rules_file()

    with open(rules_file, "r", encoding="utf-8") as file:
        data = json.load(file)

    return data.get("rules", [])


def save_rules(rules):
    rules_file = get_rules_file()

    data = {
        "version": "1.0",
        "rules": rules
    }

    with open(rules_file, "w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=4
        )


@rules_bp.route("/")
def rules_list():

    rules = load_rules()

    return render_template(
        "rules.html",
        rules=rules
    )


@rules_bp.route("/toggle/<rule_id>", methods=["POST"])
def toggle_rule(rule_id):

    rules = load_rules()

    rule_found = False

    for rule in rules:

        if rule.get("id") == rule_id:

            current_status = rule.get(
                "enabled",
                True
            )

            rule["enabled"] = not current_status

            rule_found = True

            break

    if rule_found:

        save_rules(rules)

        flash(
            f"Rule {rule_id} status updated successfully.",
            "success"
        )

    else:

        flash(
            f"Rule {rule_id} not found.",
            "error"
        )

    return redirect(
        url_for("rules.rules_list")
    )
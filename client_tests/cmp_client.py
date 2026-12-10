# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Client test logic for CMP operations."""

from jinja2 import Template
from robot.api.deco import keyword

# Jinja2 templates for CMP CLI commands, define your template here
# This translates the tests in basic.robot to the actual commands that your CMP client will execute.
openssl = """
openssl cmp
 -cmd {{ cmd }}
 -server {{ server }}
{% if secret %}-secret {{ secret }}{% endif %}
 -ref {{ ref | default('NULL-DN') }}
{% if subject %}-subject {{ subject }}{% endif %}
{% if recipient %}-recipient {{ recipient }}{% endif %}
{% if reqin %}-reqin {{ reqin }}{% endif %}
{% if reqout_only %}-reqout_only {{ reqout_only }}{% endif %}
{% if csr %}-csr {{ csr }}{% endif %}
{% if newkey %}-newkey {{ newkey }}{% endif %}
{% if certout %}-certout {{ certout }}{% endif %}
{% if unprotected_requests %}-unprotected_requests{% endif %}
{% if implicit_confirm %}-implicit_confirm{% endif %}
{% if reqout %}-reqout {{ reqout }}{% endif %}
{% if rspout %}-rspout {{ rspout }}{% endif %}
{% if oldcert %}-oldcert {{ oldcert }}{% endif %}
{% if revreason is defined and revreason is not none and revreason != '' %}-revreason {{ revreason }}{% endif %}
{% if cert %}-cert {{ cert }}{% endif %}
{% if key %}-key {{ key }}{% endif %}
{% if trusted %}-trusted {{ trusted }}{% endif %}
{% if extracerts %}-extracerts {{ extracerts }}{% endif %}
{% if ignore_keyusage %}-ignore_keyusage{% endif %}
{% if infotype %}-infotype {{ infotype }}{% endif %}
{% if cacertsout %}-cacertsout {{ cacertsout }}{% endif %}
{% if template %}-template {{ template }}{% endif %}
{% if centralkeygen %}-centralkeygen{% endif %}
{% if newkeyout %}-newkeyout {{ newkeyout }}{% endif %}
"""

gencmpclient = """
gencmpclient  {{ cmd }}
 --server {{ server }}
 --ref {{ ref }}
 --subject "{{ subject }}"
 --secret "{{ secret }}"
 {% if csr %}--csr {{ csr }}{% endif %}
 {% if newkey %}--newkey {{ newkey }}{% endif %}
 {% if certout %}--certout {{ certout }}{% endif %}
"""

embedded_cmp = """
./build/embedded_cmp
{% if cmd == "ir" %}-i{% endif %}
{% if cmd == "p10cr" or cmd == "cr" %}-c{% endif %}
{% if cmd == "kur" %}-k{% endif %}
"""


@keyword(name="Get CMP Command")
def get_cmp_command(client: str = "openssl", **kwargs) -> list:  # noqa: D417
    """Construct a CMP command based on the client and keyword arguments.

    Arguments:
    ---------
    - `client`: The CMP client to use (e.g. "openssl").
    - `**kwargs`: Keyword arguments like cmd, server, ref, subject, etc.

    Returns:
    -------
    - List of command-line arguments suitable for use with Run Process

    Example:
    -------
    | ${args}= | Get CMP Command | openssl | cmd=ir | server=http://localhost:5000 | ... |

    """
    try:
        template = Template(globals()[client])
    except KeyError as e:
        raise ValueError(f"Unsupported CMP client: {client}") from e

    rendered = template.render(**kwargs)
    return rendered.strip().split()

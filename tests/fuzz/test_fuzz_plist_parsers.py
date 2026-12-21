# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's plist parsers, fuzzed (ROADMAP 28.7).

What the agent reports from macOS and NetBSD comes out of plist parsers fed
by system tools (diskutil, pmset, pwpolicy, envstat).  Whatever the tool
prints -- truncated XML, a binary plist, an array where a dict was expected,
wrong value types -- the parser returns its empty or partial answer (or, for
``parse_envstat_xml``, its documented ValueError), and never raises anything
else out of the collector."""

import plistlib
import sys

from hypothesis import example, given
from hypothesis import strategies as st

from src.sysmanage_agent.collection import compliance_evidence_macos as compliance
from src.sysmanage_agent.collection import hardware_health_bsd_raid as bsd_raid
from src.sysmanage_agent.collection import hardware_health_macos as macos
from tests.fuzz.fuzz_support import text

# Values plistlib can write: what a real (or broken) tool could print.
_plist_scalars = st.one_of(
    st.booleans(),
    st.integers(min_value=-(2**63), max_value=2**63 - 1),
    st.floats(allow_nan=False),
    st.text(
        alphabet=st.characters(codec="utf-8", exclude_categories=("Cs", "Cc")),
        max_size=20,
    ),
    st.binary(max_size=8),
)
_plist_values = st.recursive(
    _plist_scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(
            st.text(max_size=12, alphabet="abcdefgpolicyAttribute"),
            children,
            max_size=4,
        ),
    ),
    max_leaves=12,
)


def _xml(value):
    return plistlib.dumps(value).decode("utf-8")


_documents = st.one_of(
    _plist_values.map(_xml),
    _plist_values.map(_xml).flatmap(
        lambda doc: st.integers(0, len(doc)).map(lambda cut: doc[:cut] + "</plist>")
    ),
    text,
    st.sampled_from(
        [
            "<?xml version='1.0'?><plist><dict><key>a</key></dict></plist>",
            "<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><plist>&a;</plist>",
            "<?xml version='1.0'?><plist><array/></plist>",
            "bplist00garbage</plist>",
        ]
    ),
)

# Text plistlib can write (no control characters, no lone surrogates).
_ptext = st.text(
    alphabet=st.characters(codec="utf-8", exclude_categories=("Cs", "Cc")), max_size=20
)
_POLICIES = st.dictionaries(
    st.sampled_from(
        ["policyCategoryAuthentication", "policyCategoryPasswordContent", "x"]
    ),
    st.lists(
        st.fixed_dictionaries(
            {},
            optional={
                "policyContent": st.one_of(
                    _ptext,
                    st.integers(-(2**63), 2**63 - 1),
                    st.lists(_ptext, max_size=2),
                ),
                "policyParameters": st.one_of(
                    st.dictionaries(_ptext, _plist_scalars, max_size=3),
                    st.lists(_ptext, max_size=2),
                    _ptext,
                ),
            },
        ),
        max_size=3,
    ),
    max_size=3,
)


@given(_documents)
@example("<?xml version='1.0'?><plist><dict><key>a</key></dict")
@example(
    "<?xml version='1.0'?><plist><dict><key>WholeDisks</key><integer>3</integer></dict></plist>"
)
def test_macos_disk_and_thermal_parsers(document):
    """diskutil and pmset output: a list / a result, never an exception."""
    disks = macos.parse_whole_disks(document)
    assert isinstance(disks, list)
    macos.parse_pmset_therm(document)


@given(st.one_of(_documents, _POLICIES.map(_xml)))
@example(_xml({"policyCategoryPasswordContent": [{"policyParameters": ["x"]}]}))
@example(_xml({"policyCategoryPasswordContent": [{"policyContent": 5}]}))
@example("<?xml version='1.0'?><plist><dict><key>a</key></dict</plist>")
def test_account_policies_parser(document):
    """pwpolicy output: a dict of limits, never an exception."""
    found = compliance.parse_account_policies(document)
    assert isinstance(found, dict)


@given(
    st.one_of(_documents, st.dictionaries(_ptext, _plist_values, max_size=3).map(_xml))
)
@example("<?xml version='1.0'?><plist><dict><key>a</key></dict</plist>")
def test_envstat_parser(document):
    """envstat -x: a dict of sensors, or the documented ValueError."""
    try:
        found = bsd_raid.parse_envstat_xml(document)
    except ValueError:
        return
    assert isinstance(found, dict)
    assert sys.getrecursionlimit() > 0

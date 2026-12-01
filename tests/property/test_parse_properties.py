"""Properties that must hold for any config, not just the captured ones."""

from hypothesis import given, settings
from hypothesis import strategies as st

from ciscopktrewind.model import ConfigNode, ConfigTree
from ciscopktrewind.normalize import canonical
from ciscopktrewind.parse import parse, render

# A config line: printable, no leading space, not something parse treats as noise.
_word = st.text(alphabet=st.characters(min_codepoint=33, max_codepoint=126, exclude_characters="!^#"), min_size=1, max_size=12)
line_text = (
    st.lists(_word, min_size=1, max_size=5)
    .map(" ".join)
    .filter(lambda s: s != "end" and not s.startswith(("banner", "Building", "Current", "Using")))
)


def trees(max_depth: int = 3):
    def nodes(depth):
        if depth == 0:
            return st.lists(st.builds(ConfigNode, line_text), max_size=4).map(tuple)
        return st.lists(st.builds(ConfigNode, line_text, nodes(depth - 1)), max_size=4).map(tuple)
    return nodes(max_depth).map(ConfigTree)


banner_body = st.lists(
    st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126, exclude_characters="^"), max_size=20),
    min_size=1, max_size=4,
).map("\n".join)


@settings(max_examples=300)
@given(trees())
def test_parse_inverts_render(tree):
    assert parse(render(tree)) == tree


@settings(max_examples=300)
@given(trees(), st.data())
def test_noise_never_changes_the_canonical_form(tree, data):
    """Headers, comments, blank lines, trailing spaces and `end` are invisible."""
    lines = render(tree).splitlines()
    noisy = ["Building configuration...", "", "Current configuration : 123 bytes", "!"]
    for ln in lines:
        noisy.append(ln + " " * data.draw(st.integers(0, 2)))
        noisy += data.draw(st.lists(st.sampled_from(["!", "", "! a comment"]), max_size=2))
    noisy.append("end")
    assert canonical("\n".join(noisy)) == render(tree)


@settings(max_examples=200)
@given(trees(max_depth=1), banner_body)
def test_banners_survive_verbatim(tree, body):
    banner = f"banner motd ^C{body}^C"
    text = render(tree) + banner + "\n"
    parsed = parse(text)
    assert parsed.nodes[-1].text == banner
    assert parse(render(parsed)) == parsed

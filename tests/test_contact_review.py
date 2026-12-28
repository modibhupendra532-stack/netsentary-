"""Ensure exporter corrections remain causal and preserve independent attempts."""

from training.contact_review import Bucket, Review
from netsentry import activity


def flow(group, *, reply=False, packets=3, size=0, ms=2000, syn=0, sport=50000, port=808):
    """Build a label-free fragment in the validated callback format."""
    left, right = ("A", sport), ("B", port)
    src, dst = (right, left) if reply else (left, right)
    group.observe(("0", *src, *dst, "6", "outbound" if reply else "inbound",
                   packets, size, syn, ms*1000))


def test_reply_only_continuations_and_single_openings():
    group = Bucket()
    flow(group, reply=True, ms=0)
    assert not group.resolve()[0].observed
    flow(group)
    flow(group, packets=9, size=4096)
    group1, stalled = group.resolve()
    assert not stalled and group1.counts() == (0, 0, 0)
    flow(group, syn=1)
    assert group.resolve()[0].counts() == (1, 1, 1)
    flow(group, port=41, sport=40000)
    assert group.resolve()[0].counts() == (2, 1, 1)


def test_prompt_requires_exact_empty_reverse_and_first_contact():
    limits = activity.fit([(1, 1, 1, 1, 1)]*35, [(1, 1, 1, 1, 1)]*20)
    group = Bucket()
    flow(group)
    flow(group, reply=True, sport=50001)
    assert not group.resolve()[1]
    flow(group, reply=True)
    review = Review()
    assert review.step(60000, 1, group, limits, False) == (False, True)
    assert review.step(120000, 1, group, limits, False) == (False, False)
    assert review.step(180000, 2, group, limits, False) == (False, True)
    flow(group, reply=True, size=300)
    assert not group.resolve()[1]


def test_directed_breadth_survives_fragment_correction():
    limits = activity.fit([(1, 1, 1, 1, 1)]*35, [(1, 1, 1, 1, 1)]*20)
    group = Bucket()
    for port in range(1200, 1250):
        flow(group, port=port, syn=1, packets=1)
    assert Review().step(60000, 1, group, limits, False) == (True, False)

import numpy as np
import pytest

from zeon_client.backends import StubLocalFinisher
from zeon_client.errors import ZeonError
from zeon_client.modes import ModeAChannel, ModeAConfig, ModeBChannel, route_channel
from zeon_client.secret_sharing import combine_additive_field, field_to_float, float_to_field, split_additive_field
from zeon_client.transport import make_loopback_pair
from zeon_client.zeonp import FIELD_P, MSG_TYPES


def test_mode_a_early_stop_and_local_finish(backend):
    def transform(conditioning):
        return np.full((4, 2, 2), 2.0, dtype="<f2")

    channel, server = make_loopback_pair(backend, transform, "gpu-a", response_msg_type=MSG_TYPES["TENSOR_LATENT"])
    mode_a = ModeAChannel(channel, ModeAConfig(early_stop_index=3, total_steps=20), StubLocalFinisher())
    out = mode_a.exchange(np.ones((4, 8), dtype="<f2"))
    expected = (np.full((4, 2, 2), 2.0, dtype=np.float32) * np.float32(3.0 / 4.0)).astype("<f2")
    np.testing.assert_array_equal(out, expected)
    assert mode_a.config.early_stop_t_bits != "0000000000000000"
    channel.close()
    server.close()


def test_mode_a_rejects_invalid_timestep():
    with pytest.raises(ValueError):
        ModeAConfig(early_stop_index=20, total_steps=20)
    with pytest.raises(ValueError):
        ModeAConfig(early_stop_index=-1)


def test_mode_b_field_shares_reconstruct_and_are_random():
    values = float_to_field(np.array([[1.0, -2.5], [0.25, 3.0]]))
    share0, share1 = split_additive_field(values)
    share0_again, _other = split_additive_field(values)
    assert np.all(combine_additive_field(share0, share1) == values)
    assert not np.array_equal(share0, share0_again)
    np.testing.assert_array_equal(field_to_float(combine_additive_field(share0, share1)).astype(np.float64), np.array([[1.0, -2.5], [0.25, 3.0]]))


def test_mode_b_end_to_end_linear_share_transform(backend):
    def multiply3(tensor):
        return ((np.asarray(tensor, dtype=object) * 3) % FIELD_P).astype("<u8")

    channel_a, server_a = make_loopback_pair(backend, multiply3, "party-a", response_msg_type=MSG_TYPES["RESULT_LATENT"])
    channel_b, server_b = make_loopback_pair(backend, multiply3, "party-b", response_msg_type=MSG_TYPES["RESULT_LATENT"])
    channel = ModeBChannel(channel_a, channel_b)
    conditioning = np.array([[1.0, 2.0], [3.0, 4.0]], dtype="<f2")
    out = channel.exchange(conditioning)
    np.testing.assert_allclose(out.astype(np.float64), np.array([[3.0, 6.0], [9.0, 12.0]]))
    channel_a.close()
    channel_b.close()
    server_a.close()
    server_b.close()


def test_mode_b_rejects_identical_endpoints(backend):
    channel_a, server_a = make_loopback_pair(backend, lambda tensor: tensor, "same-endpoint")
    channel_b, server_b = make_loopback_pair(backend, lambda tensor: tensor, "same-endpoint")
    with pytest.raises(ZeonError):
        ModeBChannel(channel_a, channel_b)
    channel_a.close()
    channel_b.close()
    server_a.close()
    server_b.close()


def test_mode_b_rejects_non_independent_providers(backend):
    channel_a, server_a = make_loopback_pair(backend, lambda tensor: tensor, "party-a")
    channel_b, server_b = make_loopback_pair(backend, lambda tensor: tensor, "party-b")
    providers = [{"operator_id": "shared-operator", "parent_id": None}, {"operator_id": "shared-operator", "parent_id": None}]
    with pytest.raises(ZeonError):
        ModeBChannel(channel_a, channel_b, provider_manifests=providers)
    channel_a.close()
    channel_b.close()
    server_a.close()
    server_b.close()


def test_router_selects_channels():
    sentinel_a, sentinel_b, sentinel_c = object(), object(), object()
    assert route_channel("a", mode_a=sentinel_a) is sentinel_a
    assert route_channel("B", mode_b=sentinel_b) is sentinel_b
    assert route_channel("c", mode_c=sentinel_c) is sentinel_c
    with pytest.raises(ZeonError):
        route_channel("z", mode_a=sentinel_a)


def test_fallback_channel_removed_from_production():
    import zeon_client.transport as transport

    assert not hasattr(transport, "FallbackSecureChannel")

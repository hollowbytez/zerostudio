import numpy as np
import pytest

from zeon_client.errors import ZeonError
from zeon_client.secret_sharing import DEFAULT_FRAC_BITS, combine_additive_field, field_to_float, float_to_field, split_additive_field
from zeon_client.zeonp import FIELD_P


def test_field_split_reconstructs_exactly():
    values = np.array([[0, 1, FIELD_P - 1], [123456789, FIELD_P // 2, 42]], dtype="<u8")
    share0, share1 = split_additive_field(values)
    assert share0.dtype == np.dtype("<u8") and share1.dtype == np.dtype("<u8")
    assert np.all(share0 < FIELD_P) and np.all(share1 < FIELD_P)
    np.testing.assert_array_equal(combine_additive_field(share0, share1), values)


def test_field_shares_are_random_and_independent():
    values = np.array([[7, 8]], dtype="<u8")
    share0, _share1 = split_additive_field(values)
    share0_again, _other = split_additive_field(values)
    assert not np.array_equal(share0, share0_again)


def test_field_split_rejects_out_of_range():
    with pytest.raises(ZeonError):
        split_additive_field(np.array([[FIELD_P]], dtype=object))


def test_float_fixed_point_roundtrip():
    values = np.array([[1.0, -2.5, 0.25], [0.0, -0.5, 3.0]], dtype=np.float64)
    encoded = float_to_field(values)
    assert np.all(encoded < FIELD_P)
    decoded = field_to_float(encoded)
    np.testing.assert_array_equal(decoded.astype(np.float64), values)


def test_linear_share_transform_reconstructs_over_field():
    values = float_to_field(np.array([[1.0, 2.0], [-3.0, 0.5]]))
    share0, share1 = split_additive_field(values)
    out0 = (share0.astype(object) * 3) % FIELD_P
    out1 = (share1.astype(object) * 3) % FIELD_P
    combined = combine_additive_field(out0.astype("<u8"), out1.astype("<u8"))
    expected = (values.astype(object) * 3) % FIELD_P
    np.testing.assert_array_equal(combined.astype(object), expected)
    result = field_to_float(combined, frac_bits=DEFAULT_FRAC_BITS)
    np.testing.assert_allclose(result.astype(np.float64), np.array([[3.0, 6.0], [-9.0, 1.5]]))

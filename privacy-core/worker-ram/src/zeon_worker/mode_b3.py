import json
import queue
import random
import socket
import socketserver
import struct
import threading
from dataclasses import dataclass

from .scrubbing import wipe_buffer

RING_MOD = 1 << 64
MODEB3_BUNDLE_MAGIC = b"ZB3S"
MODEB3_RESPONSE_MAGIC = b"ZB3R"
MSG_MODEB3_PEER_ROUND = 0x43
RMS_C0 = 3 << 15
RMS_C1 = -(1 << 16)
RMS_C2 = 1 << 15
PINV_C0 = 2 << 16
PINV_C1 = -(3 << 16)
PINV_C2 = 1 << 16
SILU_A = 1 << 14
SILU_B = 1 << 15
ATTN_SCALE = 1 << 16


def ring(value: int) -> int:
    return int(value) % RING_MOD


def decompose_limbs(value: int) -> tuple[int, int, int, int]:
    v = ring(value)
    return (v & 0xFFFF, (v >> 16) & 0xFFFF, (v >> 32) & 0xFFFF, (v >> 48) & 0xFFFF)


def limb_matmul_row(weights: list[int], inputs: list[int]) -> int:
    if len(weights) != len(inputs):
        raise ValueError("MODEB3_INVALID: limb matmul length mismatch")
    acc = 0
    for w_raw, x_raw in zip(weights, inputs):
        wl = decompose_limbs(w_raw)
        xl = decompose_limbs(x_raw)
        term = 0
        for a in range(4):
            if wl[a] == 0:
                continue
            for b in range(4):
                if xl[b] == 0:
                    continue
                term += (wl[a] * xl[b]) << (16 * (a + b))
        acc = (acc + term) % RING_MOD
    return acc


def mode_b3_triple_count(batch: int, d_model: int, d_ff: int, blocks: int) -> int:
    if batch < 1 or d_model < 1 or d_ff < 1 or blocks < 1:
        raise ValueError("MODEB3_INVALID: dimensions must be positive")
    per_block = (
        2 * batch * batch * d_model
        + 2 * batch * batch
        + 4 * batch * d_model
        + 3 * batch
        + 2 * batch * d_ff
    )
    return per_block * blocks


@dataclass
class BlockWeights:
    wq: list[list[int]]
    wk: list[list[int]]
    wv: list[list[int]]
    wo: list[list[int]]
    wup: list[list[int]]
    wgate: list[list[int]]
    wdown: list[list[int]]
    bq: list[int] | None = None
    bk: list[int] | None = None
    bv: list[int] | None = None
    bo: list[int] | None = None
    bup: list[int] | None = None
    bgate: list[int] | None = None
    bdown: list[int] | None = None


def _matrix_rows(
    matrix: list[list[int]], out_dim: int, in_dim: int, name: str
) -> list[list[int]]:
    rows = [[ring(v) for v in row] for row in matrix]
    if len(rows) != out_dim or any(len(row) != in_dim for row in rows):
        raise ValueError(f"MODEB3_INVALID: {name} must be {out_dim}x{in_dim}")
    return rows


def _bias_values(bias: list[int] | None, out_dim: int, name: str) -> list[int]:
    if bias is None:
        return [0] * out_dim
    values = [ring(v) for v in bias]
    if len(values) != out_dim:
        raise ValueError(f"MODEB3_INVALID: {name} length must be {out_dim}")
    return values


def stub_block_weights(
    d_model: int, d_ff: int, blocks: int, seed: int = 1234
) -> list[BlockWeights]:
    if d_model < 1 or d_ff < 1 or blocks < 1:
        raise ValueError("MODEB3_INVALID: stub weight dimensions must be positive")
    rng = random.Random(seed)

    def mat(out_dim: int, in_dim: int) -> list[list[int]]:
        return [[rng.randint(-8, 8) for _ in range(in_dim)] for _ in range(out_dim)]

    def bias(out_dim: int) -> list[int]:
        return [rng.randint(-4, 4) for _ in range(out_dim)]

    result = []
    for _ in range(blocks):
        result.append(
            BlockWeights(
                wq=mat(d_model, d_model),
                wk=mat(d_model, d_model),
                wv=mat(d_model, d_model),
                wo=mat(d_model, d_model),
                wup=mat(d_ff, d_model),
                wgate=mat(d_ff, d_model),
                wdown=mat(d_model, d_ff),
                bq=bias(d_model),
                bk=bias(d_model),
                bv=bias(d_model),
                bo=bias(d_model),
                bup=bias(d_ff),
                bgate=bias(d_ff),
                bdown=bias(d_model),
            )
        )
    return result


def load_block_weights_json(text: str) -> list[BlockWeights]:
    parsed = json.loads(text)
    if not isinstance(parsed, list) or not parsed:
        raise ValueError("MODEB3_INVALID: weights JSON must be a non-empty list")
    result = []
    for entry in parsed:
        result.append(
            BlockWeights(
                wq=entry["wq"],
                wk=entry["wk"],
                wv=entry["wv"],
                wo=entry["wo"],
                wup=entry["wup"],
                wgate=entry["wgate"],
                wdown=entry["wdown"],
                bq=entry.get("bq"),
                bk=entry.get("bk"),
                bv=entry.get("bv"),
                bo=entry.get("bo"),
                bup=entry.get("bup"),
                bgate=entry.get("bgate"),
                bdown=entry.get("bdown"),
            )
        )
    return result


def pack_peer_round(round_id: int, first: list[int], second: list[int]) -> bytes:
    if len(first) != len(second):
        raise ValueError("MODEB3_INVALID: peer round share counts differ")
    return (
        struct.pack("<QI", int(round_id), len(first))
        + b"".join(struct.pack("<Q", ring(v)) for v in first)
        + b"".join(struct.pack("<Q", ring(v)) for v in second)
    )


def parse_peer_round(payload: bytes) -> tuple[int, list[int], list[int]]:
    raw = bytes(payload)
    if len(raw) < 12:
        raise ValueError("MODEB3_INVALID: truncated peer round")
    round_id, count = struct.unpack_from("<QI", raw, 0)
    expected = 12 + 16 * count
    if len(raw) != expected:
        raise ValueError("MODEB3_INVALID: peer round length mismatch")
    values = struct.unpack_from(f"<{2 * count}Q", raw, 12) if count else ()
    return (
        int(round_id),
        [int(v) for v in values[:count]],
        [int(v) for v in values[count:]],
    )


class DirectPeerLink:
    def __init__(self, other: "ModeB3PartyEvaluator") -> None:
        self._other = other

    def open_values(
        self, eps0: list[int], delta0: list[int]
    ) -> tuple[list[int], list[int]]:
        return self._other.handle_peer_open(eps0, delta0)


class ZeonPPeerLink:
    def __init__(
        self,
        peer_worker_instance: object,
        peer_job_context_json: bytes,
        host: str,
        port: int,
        timeout: float = 120.0,
    ) -> None:
        self._worker = peer_worker_instance
        self._job_context = bytes(peer_job_context_json)
        self._host = host
        self._port = int(port)
        self._timeout = timeout
        self._sock: socket.socket | None = None
        self._session: object | None = None
        self._round = 0

    def _read_exact(self, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            piece = self._sock.recv(count - len(chunks))
            if not piece:
                raise ConnectionError("peer worker closed connection")
            chunks.extend(piece)
        return bytes(chunks)

    def _exchange(self, payload: bytes) -> bytes:
        assert self._sock is not None
        self._sock.sendall(struct.pack("<Q", len(payload)) + payload)
        (size,) = struct.unpack("<Q", self._read_exact(8))
        if size > 2 * 1024 * 1024:
            raise ValueError("MODEB3_INVALID: peer response too large")
        return self._read_exact(size) if size else b""

    def _ensure_session(self) -> object:
        if self._session is not None:
            return self._session
        self._sock = socket.create_connection(
            (self._host, self._port), timeout=self._timeout
        )
        self._sock.settimeout(self._timeout)
        factory = getattr(self._worker, "worker_session", None) or getattr(
            self._worker, "client_session"
        )
        session = factory(self._job_context)
        for _ in range(64):
            outgoing = session.next_outgoing()
            if outgoing is None:
                if session.state() == "ESTABLISHED":
                    break
                resp = self._exchange(b"")
                if not resp:
                    break
                session.inbound(bytes(resp))
                continue
            session.inbound(bytes(self._exchange(bytes(outgoing))))
        if session.state() != "ESTABLISHED":
            raise ValueError(
                f"MODEB3_INVALID: peer handshake did not reach ESTABLISHED (state={session.state()})"
            )
        self._session = session
        return session

    def open_values(
        self, eps0: list[int], delta0: list[int]
    ) -> tuple[list[int], list[int]]:
        session = self._ensure_session()
        round_id = self._round
        self._round += 1
        payload = pack_peer_round(round_id, eps0, delta0)
        frame = bytes(session.seal(MSG_MODEB3_PEER_ROUND, payload))
        resp = self._exchange(frame)
        for _ in range(4096):
            if resp:
                session.inbound(bytes(resp))
            while True:
                item = session.next_inbound()
                if item is None:
                    break
                got_type = int(item[0])
                if got_type != MSG_MODEB3_PEER_ROUND:
                    continue
                got_id, eps1, delta1 = parse_peer_round(bytes(item[1]))
                if got_id != round_id:
                    raise ValueError("MODEB3_INVALID: peer round id mismatch")
                return eps1, delta1
            resp = self._exchange(b"")
        raise TimeoutError("MODEB3_INVALID: peer round timed out")

    def close(self) -> None:
        if self._session is not None:
            close = getattr(self._session, "close", None)
            if callable(close):
                close()
            self._session = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None


class ModeB3PartyEvaluator:
    def __init__(
        self,
        weights: list[BlockWeights],
        party_id: int = 0,
        peer_link: object | None = None,
        tamper_output: bool = False,
        tamper_mac: bool = False,
    ) -> None:
        if party_id not in (0, 1) or isinstance(party_id, bool):
            raise ValueError("MODEB3_INVALID: party_id must be 0 or 1")
        if not weights:
            raise ValueError("MODEB3_INVALID: at least one block is required")
        self._party_id = int(party_id)
        self._peer_link = peer_link
        self.tamper_output = bool(tamper_output)
        self.tamper_mac = bool(tamper_mac)
        normalized: list[BlockWeights] = []
        d_model: int | None = None
        d_ff: int | None = None
        for bw in weights:
            rows0 = bw.wq
            if not rows0 or not rows0[0]:
                raise ValueError("MODEB3_INVALID: weight matrices must be non-empty")
            if any(len(row) != len(rows0) for row in rows0):
                raise ValueError("MODEB3_INVALID: wq must be square d_model x d_model")
            if d_model is None:
                d_model = len(rows0)
            if len(rows0) != d_model:
                raise ValueError("MODEB3_INVALID: inconsistent d_model across blocks")
            ff = len(bw.wup)
            if ff < 1:
                raise ValueError("MODEB3_INVALID: wup must have at least one row")
            if d_ff is None:
                d_ff = ff
            if ff != d_ff:
                raise ValueError("MODEB3_INVALID: inconsistent d_ff across blocks")
            normalized.append(
                BlockWeights(
                    wq=_matrix_rows(bw.wq, d_model, d_model, "wq"),
                    wk=_matrix_rows(bw.wk, d_model, d_model, "wk"),
                    wv=_matrix_rows(bw.wv, d_model, d_model, "wv"),
                    wo=_matrix_rows(bw.wo, d_model, d_model, "wo"),
                    wup=_matrix_rows(bw.wup, d_ff, d_model, "wup"),
                    wgate=_matrix_rows(bw.wgate, d_ff, d_model, "wgate"),
                    wdown=_matrix_rows(bw.wdown, d_model, d_ff, "wdown"),
                    bq=_bias_values(bw.bq, d_model, "bq"),
                    bk=_bias_values(bw.bk, d_model, "bk"),
                    bv=_bias_values(bw.bv, d_model, "bv"),
                    bo=_bias_values(bw.bo, d_model, "bo"),
                    bup=_bias_values(bw.bup, d_ff, "bup"),
                    bgate=_bias_values(bw.bgate, d_ff, "bgate"),
                    bdown=_bias_values(bw.bdown, d_model, "bdown"),
                )
            )
        self._weights = normalized
        self._d_model = int(d_model)
        self._d_ff = int(d_ff)
        self._inbox: queue.Queue = queue.Queue()
        self._outbox: queue.Queue = queue.Queue()
        self._ready = threading.Event()
        self._done = threading.Event()
        self._result: tuple[list[list[int]], list[list[int]]] | None = None
        self._error: BaseException | None = None
        self._responder_thread: threading.Thread | None = None
        self._triples: list[tuple[int, int, int, int, int, int]] = []
        self._triple_idx = 0
        self._alpha_share = 0
        self._x0: list[list[int]] = []
        self._g0: list[list[int]] = []
        self._batch = 0

    @property
    def party_id(self) -> int:
        return self._party_id

    @property
    def d_model(self) -> int:
        return self._d_model

    @property
    def d_ff(self) -> int:
        return self._d_ff

    @property
    def blocks(self) -> int:
        return len(self._weights)

    def set_peer_link(self, peer_link: object) -> None:
        self._peer_link = peer_link

    def initialize(self, data: bytes | bytearray) -> None:
        raw = bytes(data)
        try:
            if len(raw) < 8 or raw[:4] != MODEB3_BUNDLE_MAGIC:
                raise ValueError("MODEB3_INVALID: bad MODE_B3 bundle magic")
            (header_len,) = struct.unpack_from("<I", raw, 4)
            offset = 8 + header_len
            if len(raw) < offset + 8:
                raise ValueError("MODEB3_INVALID: truncated MODE_B3 bundle")
            header = json.loads(raw[8:offset].decode("utf-8"))
            batch = int(header["batch"])
            d_model = int(header["d_model"])
            d_ff = int(header["d_ff"])
            blocks = int(header["blocks"])
            triple_count = int(header["triple_count"])
            if (
                d_model != self._d_model
                or d_ff != self._d_ff
                or blocks != len(self._weights)
            ):
                raise ValueError(
                    "MODEB3_INVALID: bundle dimensions do not match worker weights"
                )
            if triple_count != mode_b3_triple_count(batch, d_model, d_ff, blocks):
                raise ValueError(
                    "MODEB3_INVALID: triple count does not match block program"
                )
            count = batch * d_model
            expected = offset + count * 8 * 2 + 8 + triple_count * 48
            if len(raw) != expected:
                raise ValueError("MODEB3_INVALID: bundle length mismatch")
            x_vals = struct.unpack_from(f"<{count}Q", raw, offset) if count else ()
            g_vals = (
                struct.unpack_from(f"<{count}Q", raw, offset + count * 8)
                if count
                else ()
            )
            alpha_offset = offset + count * 16
            (alpha_share,) = struct.unpack_from("<Q", raw, alpha_offset)
            triples = []
            pos = alpha_offset + 8
            for _ in range(triple_count):
                triples.append(
                    tuple(int(v) for v in struct.unpack_from("<6Q", raw, pos))
                )
                pos += 48
            self._batch = batch
            self._x0 = [
                [int(x_vals[r * d_model + c]) for c in range(d_model)]
                for r in range(batch)
            ]
            self._g0 = [
                [int(g_vals[r * d_model + c]) for c in range(d_model)]
                for r in range(batch)
            ]
            self._alpha_share = int(alpha_share)
            self._triples = triples
            self._triple_idx = 0
            self._inbox = queue.Queue()
            self._outbox = queue.Queue()
            self._result = None
            self._error = None
            self._done.clear()
            self._ready.set()
        finally:
            if isinstance(data, bytearray):
                wipe_buffer(data)

    def _pop_triple(self) -> tuple[int, int, int, int, int, int]:
        if self._triple_idx >= len(self._triples):
            raise ValueError("MODEB3_INVALID: exhausted Beaver triples")
        triple = self._triples[self._triple_idx]
        self._triple_idx += 1
        return triple

    def _linear(
        self,
        z_rows: list[list[int]],
        g_rows: list[list[int]],
        weight: list[list[int]],
        bias: list[int],
    ) -> tuple[list[list[int]], list[list[int]]]:
        z_out: list[list[int]] = []
        g_out: list[list[int]] = []
        for r in range(len(z_rows)):
            z_row = []
            g_row = []
            for o in range(len(weight)):
                z_val = limb_matmul_row(weight[o], z_rows[r])
                if self._party_id == 0:
                    z_val = (z_val + bias[o]) % RING_MOD
                g_val = (
                    limb_matmul_row(weight[o], g_rows[r]) + self._alpha_share * bias[o]
                ) % RING_MOD
                z_row.append(z_val)
                g_row.append(g_val)
            z_out.append(z_row)
            g_out.append(g_row)
        return z_out, g_out

    def _poly_rows(
        self,
        v_rows: list[list[int]],
        v2_rows: list[list[int]],
        gv_rows: list[list[int]],
        gv2_rows: list[list[int]],
        c0: int,
        c1: int,
        c2: int,
    ) -> tuple[list[list[int]], list[list[int]]]:
        z_out = []
        g_out = []
        for r in range(len(v_rows)):
            z_row = []
            g_row = []
            for c in range(len(v_rows[r])):
                z_val = (ring(c1) * v_rows[r][c] + ring(c2) * v2_rows[r][c]) % RING_MOD
                if self._party_id == 0:
                    z_val = (z_val + ring(c0)) % RING_MOD
                g_val = (
                    ring(c1) * gv_rows[r][c]
                    + ring(c2) * gv2_rows[r][c]
                    + self._alpha_share * ring(c0)
                ) % RING_MOD
                z_row.append(z_val)
                g_row.append(g_val)
            z_out.append(z_row)
            g_out.append(g_row)
        return z_out, g_out

    def _rmsnorm(self, x: list[list[int]], g: list[list[int]]):
        batch = len(x)
        d = len(x[0])
        flat_x = [v for row in x for v in row]
        sqz, sqg = yield ("mul", flat_x, flat_x)
        sq_rows = [[sqz[r * d + c] for c in range(d)] for r in range(batch)]
        sqg_rows = [[sqg[r * d + c] for c in range(d)] for r in range(batch)]
        s_z = [sum(row) % RING_MOD for row in sq_rows]
        s_g = [sum(row) % RING_MOD for row in sqg_rows]
        s2z, s2g = yield ("mul", list(s_z), list(s_z))
        p_z, _p_g = self._poly_rows(
            [[v] for v in s_z],
            [[v] for v in s2z],
            [[v] for v in s_g],
            [[v] for v in s2g],
            RMS_C0,
            RMS_C1,
            RMS_C2,
        )
        p_expanded_z = [p_z[r][0] for r in range(batch) for _ in range(d)]
        hz, hg = yield ("mul", flat_x, p_expanded_z)
        return [[hz[r * d + c] for c in range(d)] for r in range(batch)], [
            [hg[r * d + c] for c in range(d)] for r in range(batch)
        ]

    def _attention(
        self,
        qz: list[list[int]],
        qg: list[list[int]],
        kz: list[list[int]],
        kg: list[list[int]],
        vz: list[list[int]],
        vg: list[list[int]],
        bw: BlockWeights,
    ):
        batch = len(qz)
        d = len(qz[0])
        xs: list[int] = []
        ys: list[int] = []
        for i in range(batch):
            for j in range(batch):
                for t in range(d):
                    xs.append(qz[i][t])
                    ys.append(kz[j][t])
        prodz, prodg = yield ("mul", xs, ys)
        scores_z = [[0] * batch for _ in range(batch)]
        scores_g = [[0] * batch for _ in range(batch)]
        pos = 0
        for i in range(batch):
            for j in range(batch):
                acc_z = 0
                acc_g = 0
                for _t in range(d):
                    acc_z = (acc_z + prodz[pos]) % RING_MOD
                    acc_g = (acc_g + prodg[pos]) % RING_MOD
                    pos += 1
                scores_z[i][j] = (acc_z * ATTN_SCALE) % RING_MOD
                scores_g[i][j] = (acc_g * ATTN_SCALE) % RING_MOD
        flat_s = [scores_z[i][j] for i in range(batch) for j in range(batch)]
        ssqz, ssqg = yield ("mul", flat_s, flat_s)
        ssq_rows = [[ssqz[i * batch + j] for j in range(batch)] for i in range(batch)]
        ssqg_rows = [[ssqg[i * batch + j] for j in range(batch)] for i in range(batch)]
        r_z = [sum(row) % RING_MOD for row in ssq_rows]
        r_g = [sum(row) % RING_MOD for row in ssqg_rows]
        r2z, r2g = yield ("mul", list(r_z), list(r_z))
        pinv_z, _pinv_g = self._poly_rows(
            [[v] for v in r_z],
            [[v] for v in r2z],
            [[v] for v in r_g],
            [[v] for v in r2g],
            PINV_C0,
            PINV_C1,
            PINV_C2,
        )
        expanded_pinv = [pinv_z[i][0] for i in range(batch) for _ in range(batch)]
        wz, _wg = yield ("mul", list(ssqz), expanded_pinv)
        w_rows = [[wz[i * batch + j] for j in range(batch)] for i in range(batch)]
        xs2: list[int] = []
        ys2: list[int] = []
        for i in range(batch):
            for j in range(batch):
                for t in range(d):
                    xs2.append(w_rows[i][j])
                    ys2.append(vz[j][t])
        ctx_prodz, ctx_prodg = yield ("mul", xs2, ys2)
        ctx_z = [[0] * d for _ in range(batch)]
        ctx_g = [[0] * d for _ in range(batch)]
        pos2 = 0
        for i in range(batch):
            for j in range(batch):
                for t in range(d):
                    ctx_z[i][t] = (ctx_z[i][t] + ctx_prodz[pos2]) % RING_MOD
                    ctx_g[i][t] = (ctx_g[i][t] + ctx_prodg[pos2]) % RING_MOD
                    pos2 += 1
        return self._linear(ctx_z, ctx_g, bw.wo, bw.bo)

    def _program(self, x: list[list[int]], g: list[list[int]]):
        for bw in self._weights:
            hz, hg = yield from self._rmsnorm(x, g)
            qz, qg = self._linear(hz, hg, bw.wq, bw.bq)
            kz, kg = self._linear(hz, hg, bw.wk, bw.bk)
            vz, vg = self._linear(hz, hg, bw.wv, bw.bv)
            attn_z, attn_g = yield from self._attention(qz, qg, kz, kg, vz, vg, bw)
            y_z = [
                [(x[r][c] + attn_z[r][c]) % RING_MOD for c in range(len(x[r]))]
                for r in range(len(x))
            ]
            y_g = [
                [(g[r][c] + attn_g[r][c]) % RING_MOD for c in range(len(x[r]))]
                for r in range(len(x))
            ]
            h2z, h2g = yield from self._rmsnorm(y_z, y_g)
            up_z, _up_g = self._linear(h2z, h2g, bw.wup, bw.bup)
            gate_z, _gate_g = self._linear(h2z, h2g, bw.wgate, bw.bgate)
            flat_gate_z = [v for row in gate_z for v in row]
            g2z, _g2g = yield ("mul", flat_gate_z, flat_gate_z)
            d_ff = len(gate_z[0])
            silu_z = [
                [
                    (ring(SILU_A) * g2z[r * d_ff + c] + ring(SILU_B) * gate_z[r][c])
                    % RING_MOD
                    for c in range(d_ff)
                ]
                for r in range(len(gate_z))
            ]
            flat_silu = [v for row in silu_z for v in row]
            hidden_z, hidden_g = yield (
                "mul",
                flat_silu,
                [v for row in up_z for v in row],
            )
            hidden_rows_z = [
                [hidden_z[r * d_ff + c] for c in range(d_ff)]
                for r in range(len(silu_z))
            ]
            hidden_rows_g = [
                [hidden_g[r * d_ff + c] for c in range(d_ff)]
                for r in range(len(silu_z))
            ]
            ffn_z, ffn_g = self._linear(
                hidden_rows_z, hidden_rows_g, bw.wdown, bw.bdown
            )
            x = [
                [(y_z[r][c] + ffn_z[r][c]) % RING_MOD for c in range(len(y_z[r]))]
                for r in range(len(y_z))
            ]
            g = [
                [(y_g[r][c] + ffn_g[r][c]) % RING_MOD for c in range(len(y_g[r]))]
                for r in range(len(y_g))
            ]
        return x, g

    def _drive_gen(self, mul_handler) -> tuple[list[list[int]], list[list[int]]]:
        gen = self._program(
            [list(row) for row in self._x0], [list(row) for row in self._g0]
        )
        try:
            req = next(gen)
        except StopIteration as stop:
            return stop.value
        while True:
            result = mul_handler(list(req[1]), list(req[2]))
            try:
                req = gen.send(result)
            except StopIteration as stop:
                return stop.value

    def run_driver(
        self, peer_link: object | None = None
    ) -> tuple[list[list[int]], list[list[int]]]:
        link = peer_link if peer_link is not None else self._peer_link
        if link is None:
            raise ValueError("MODEB3_INVALID: driver party requires a peer link")

        def handler(xs: list[int], ys: list[int]) -> tuple[list[int], list[int]]:
            triples = [self._pop_triple() for _ in xs]
            eps0 = [(x - triples[i][0]) % RING_MOD for i, x in enumerate(xs)]
            delta0 = [(y - triples[i][1]) % RING_MOD for i, y in enumerate(ys)]
            eps1, delta1 = link.open_values(eps0, delta0)
            if len(eps1) != len(xs) or len(delta1) != len(xs):
                raise ValueError("MODEB3_INVALID: peer opening share count mismatch")
            z_out = []
            g_out = []
            for i in range(len(xs)):
                a_s, b_s, c_s, ga_s, gb_s, gc_s = triples[i]
                eps = (eps0[i] + int(eps1[i])) % RING_MOD
                delta = (delta0[i] + int(delta1[i])) % RING_MOD
                z_i = (c_s + eps * b_s + delta * a_s) % RING_MOD
                if self._party_id == 0:
                    z_i = (z_i + eps * delta) % RING_MOD
                z_out.append(z_i)
                g_out.append(
                    (gc_s + eps * gb_s + delta * ga_s + eps * delta * self._alpha_share)
                    % RING_MOD
                )
            return z_out, g_out

        return self._drive_gen(handler)

    def run_plain(self, x_rows: list[list[int]]) -> list[list[int]]:
        saved_x, saved_g = self._x0, self._g0
        saved_alpha = self._alpha_share
        self._x0 = [[ring(v) for v in row] for row in x_rows]
        self._g0 = [[0] * len(row) for row in x_rows]
        self._alpha_share = 0
        try:

            def handler(xs: list[int], ys: list[int]) -> tuple[list[int], list[int]]:
                return [(a * b) % RING_MOD for a, b in zip(xs, ys)], [0] * len(xs)

            result, _gamma = self._drive_gen(handler)
            return result
        finally:
            self._x0, self._g0, self._alpha_share = saved_x, saved_g, saved_alpha

    def start_responder(self) -> None:
        if self._responder_thread is not None and self._responder_thread.is_alive():
            return
        self._responder_thread = threading.Thread(
            target=self._respond_loop, daemon=True
        )
        self._responder_thread.start()

    def _respond_loop(self) -> None:
        self._ready.wait()
        try:
            gen = self._program(
                [list(row) for row in self._x0], [list(row) for row in self._g0]
            )
            try:
                req = next(gen)
            except StopIteration as stop:
                self._result = stop.value
                return
            while True:
                item = self._inbox.get()
                if item is None:
                    return
                eps0, delta0 = item
                xs, ys = list(req[1]), list(req[2])
                if len(eps0) != len(xs) or len(delta0) != len(ys):
                    raise ValueError("MODEB3_INVALID: peer opening count mismatch")
                triples = [self._pop_triple() for _ in xs]
                eps1 = [(x - triples[i][0]) % RING_MOD for i, x in enumerate(xs)]
                delta1 = [(y - triples[i][1]) % RING_MOD for i, y in enumerate(ys)]
                self._outbox.put((eps1, delta1))
                z_out = []
                g_out = []
                for i in range(len(xs)):
                    a_s, b_s, c_s, ga_s, gb_s, gc_s = triples[i]
                    eps = (int(eps0[i]) + eps1[i]) % RING_MOD
                    delta = (int(delta0[i]) + delta1[i]) % RING_MOD
                    z_i = (c_s + eps * b_s + delta * a_s) % RING_MOD
                    if self._party_id == 0:
                        z_i = (z_i + eps * delta) % RING_MOD
                    z_out.append(z_i)
                    g_out.append(
                        (
                            gc_s
                            + eps * gb_s
                            + delta * ga_s
                            + eps * delta * self._alpha_share
                        )
                        % RING_MOD
                    )
                try:
                    req = gen.send((z_out, g_out))
                except StopIteration as stop:
                    self._result = stop.value
                    return
        except BaseException as exc:
            self._error = exc
        finally:
            self._done.set()

    def handle_peer_open(
        self, eps0: list[int], delta0: list[int]
    ) -> tuple[list[int], list[int]]:
        self._inbox.put(([int(v) for v in eps0], [int(v) for v in delta0]))
        try:
            eps1, delta1 = self._outbox.get(timeout=120)
        except queue.Empty as exc:
            raise TimeoutError(
                "MODEB3_INVALID: responder peer opening timed out"
            ) from exc
        return list(eps1), list(delta1)

    def wait_result(
        self, timeout: float = 180.0
    ) -> tuple[list[list[int]], list[list[int]]]:
        if not self._done.wait(timeout=timeout):
            raise TimeoutError("MODEB3_INVALID: responder block evaluation timed out")
        if self._error is not None:
            raise self._error
        if self._result is None:
            raise ValueError("MODEB3_INVALID: responder finished without a result")
        return self._result

    def _pack_response(self, result: tuple[list[list[int]], list[list[int]]]) -> bytes:
        z_rows, g_rows = result
        z_copy = [list(row) for row in z_rows]
        g_copy = [list(row) for row in g_rows]
        if self.tamper_output and z_copy and z_copy[0]:
            z_copy[0][0] = (z_copy[0][0] ^ 1) % RING_MOD
        if self.tamper_mac and g_copy and g_copy[0]:
            g_copy[0][0] = (g_copy[0][0] ^ 1) % RING_MOD
        header = {"batch": len(z_copy), "d_model": len(z_copy[0]) if z_copy else 0}
        header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        flat_z = [v for row in z_copy for v in row]
        flat_g = [v for row in g_copy for v in row]
        return (
            MODEB3_RESPONSE_MAGIC
            + struct.pack("<I", len(header_bytes))
            + header_bytes
            + b"".join(struct.pack("<Q", ring(v)) for v in flat_z)
            + b"".join(struct.pack("<Q", ring(v)) for v in flat_g)
        )

    def run_bundle(self, data: bytes | bytearray) -> bytes:
        self.initialize(data)
        if self._party_id == 1:
            self.start_responder()
            result = self.wait_result()
        else:
            result = self.run_driver()
        packed = self._pack_response(result)
        return packed


def evaluate_plain(
    x_rows: list[list[int]], weights: list[BlockWeights]
) -> list[list[int]]:
    evaluator = ModeB3PartyEvaluator(weights, party_id=0)
    return evaluator.run_plain(x_rows)


class _PeerConnectionState:
    def __init__(
        self,
        evaluator: ModeB3PartyEvaluator,
        worker_instance: object,
        job_context_json: bytes,
    ) -> None:
        self._evaluator = evaluator
        self._worker = worker_instance
        self._job_context = bytes(job_context_json)
        self._session: object | None = None
        self._queue: list[bytes] = []

    def _ensure_session(self) -> object:
        if self._session is not None:
            return self._session
        factory = getattr(self._worker, "worker_session", None) or getattr(
            self._worker, "client_session"
        )
        self._session = factory(self._job_context)
        return self._session

    def _drain_outgoing(self) -> None:
        while True:
            frame = self._session.next_outgoing()
            if frame is None:
                return
            self._queue.append(bytes(frame))

    def feed(self, payload: bytes) -> bytes:
        session = self._ensure_session()
        if payload:
            session.inbound(bytes(payload))
        self._drain_outgoing()
        while True:
            item = session.next_inbound()
            if item is None:
                break
            if int(item[0]) != MSG_MODEB3_PEER_ROUND:
                continue
            round_id, eps0, delta0 = parse_peer_round(bytes(item[1]))
            eps1, delta1 = self._evaluator.handle_peer_open(eps0, delta0)
            response = pack_peer_round(round_id, eps1, delta1)
            self._queue.append(bytes(session.seal(MSG_MODEB3_PEER_ROUND, response)))
            self._drain_outgoing()
        if self._queue:
            return self._queue.pop(0)
        return b""

    def close(self) -> None:
        if self._session is not None:
            close = getattr(self._session, "close", None)
            if callable(close):
                close()
            self._session = None


def _read_exact_peer(connection: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        piece = connection.recv(count - len(chunks))
        if not piece:
            raise ConnectionError("peer closed connection")
        chunks.extend(piece)
    return bytes(chunks)


class _PeerHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        assert isinstance(server, PeerListenerServer)
        self.request.settimeout(300.0)
        state = _PeerConnectionState(
            server.evaluator, server.worker_instance, server.job_context_json
        )
        try:
            while True:
                header = _read_exact_peer(self.request, 8)
                (size,) = struct.unpack("<Q", header)
                if size > 2 * 1024 * 1024:
                    return
                payload = _read_exact_peer(self.request, size) if size else b""
                response = state.feed(payload)
                self.request.sendall(struct.pack("<Q", len(response)) + response)
        except (ConnectionError, OSError, ValueError, TimeoutError):
            return
        except Exception:
            return
        finally:
            state.close()


class PeerListenerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        evaluator: ModeB3PartyEvaluator,
        worker_instance: object,
        job_context_json: bytes,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.evaluator = evaluator
        self.worker_instance = worker_instance
        self.job_context_json = bytes(job_context_json)
        super().__init__((host, int(port)), _PeerHandler)

    @property
    def bound_address(self) -> tuple[str, int]:
        addr = self.server_address
        return (str(addr[0]), int(addr[1]))

    def handle_error(self, request, client_address) -> None:
        return

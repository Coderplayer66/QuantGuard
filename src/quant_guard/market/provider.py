"""Server-side MarketDataProvider protocol, static fixture, and exchange feed.

Callers (AI agents) are NOT trusted to supply quotes or funding rates.
Any upstream failure raises MarketDataUnavailable so the gateway fails closed.
"""

from __future__ import annotations

import math
import threading
import time
from typing import Callable, Protocol

import httpx

from quant_guard.firewall.order_firewall import MarketQuote


class MarketDataUnavailable(RuntimeError):
    """Raised when authoritative server-side market data cannot be retrieved."""


class MarketDataProvider(Protocol):
    def get_quote(self, venue: str, symbol: str) -> MarketQuote: ...


def to_okx_inst_id(symbol: str) -> str:
    """Convert unified perp symbol (e.g. BTCUSDT) to OKX swap instId (BTC-USDT-SWAP)."""
    sym = str(symbol).upper().strip()
    if sym.endswith("-SWAP"):
        return sym
    for quote_asset in ("USDT", "USDC", "USD"):
        if sym.endswith(quote_asset) and len(sym) > len(quote_asset):
            base = sym[: -len(quote_asset)]
            return f"{base}-{quote_asset}-SWAP"
    raise MarketDataUnavailable(f"Cannot map symbol '{symbol}' to OKX SWAP instId")


def _finite_float(val: object, field_name: str) -> float:
    try:
        num = float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise MarketDataUnavailable(f"Invalid numeric field '{field_name}': {val!r}") from exc
    if not math.isfinite(num):
        raise MarketDataUnavailable(f"Non-finite field '{field_name}': {val!r}")
    return num


class StaticMarketData:
    """In-memory deterministic quote source for tests, paper sims, and Pages export."""

    def __init__(
        self,
        quotes: dict[tuple[str, str] | str, MarketQuote] | None = None,
    ) -> None:
        self._quotes: dict[tuple[str, str] | str, MarketQuote] = {}
        if quotes:
            for k, v in quotes.items():
                if isinstance(k, tuple):
                    self._quotes[(k[0].lower().strip(), k[1].upper().strip())] = v
                else:
                    self._quotes[k.upper().strip()] = v

    def set_quote(self, symbol: str, quote: MarketQuote, *, venue: str | None = None) -> None:
        sym = symbol.upper().strip()
        if venue is not None:
            self._quotes[(venue.lower().strip(), sym)] = quote
        else:
            self._quotes[sym] = quote

    def get_quote(self, venue: str, symbol: str) -> MarketQuote:
        v = str(venue).lower().strip()
        s = str(symbol).upper().strip()
        if (v, s) in self._quotes:
            return self._quotes[(v, s)]
        if s in self._quotes:
            return self._quotes[s]
        raise MarketDataUnavailable(f"No static quote configured for {v}:{s}")


# Default read-only market data base URLs (testnet endpoints for Binance/Bybit, public ticker for OKX)
DEFAULT_BINANCE_FEED_URL = "https://testnet.binancefuture.com"
DEFAULT_BYBIT_FEED_URL = "https://api-testnet.bybit.com"
DEFAULT_OKX_FEED_URL = "https://www.okx.com"


class PublicExchangeFeed:
    """Read-only exchange ticker + funding feed using httpx with TTL cache and fail-closed errors."""

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 3.0,
        cache_ttl_sec: float = 2.0,
        binance_base_url: str = DEFAULT_BINANCE_FEED_URL,
        bybit_base_url: str = DEFAULT_BYBIT_FEED_URL,
        okx_base_url: str = DEFAULT_OKX_FEED_URL,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._client = httpx.Client(transport=transport, timeout=timeout_sec, trust_env=False)
        self._cache_ttl = max(0.0, float(cache_ttl_sec))
        self._clock = clock if clock is not None else time.time
        self._binance_base = binance_base_url.rstrip("/")
        self._bybit_base = bybit_base_url.rstrip("/")
        self._okx_base = okx_base_url.rstrip("/")
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, str], tuple[float, MarketQuote]] = {}

    def close(self) -> None:
        self._client.close()

    def _get_json(self, url: str, params: dict[str, str]) -> dict:
        try:
            resp = self._client.get(url, params=params)
            if resp.status_code >= 400:
                raise MarketDataUnavailable(f"Upstream HTTP {resp.status_code} from {url}")
            data = resp.json()
        except MarketDataUnavailable:
            raise
        except Exception as exc:
            raise MarketDataUnavailable(f"Market data fetch failed for {url}: {exc}") from exc
        if not isinstance(data, dict):
            raise MarketDataUnavailable(f"Unexpected non-object JSON from {url}")
        return data

    def _fetch_binance(self, symbol: str, now: float) -> MarketQuote:
        book = self._get_json(f"{self._binance_base}/fapi/v1/ticker/bookTicker", {"symbol": symbol})
        prem = self._get_json(f"{self._binance_base}/fapi/v1/premiumIndex", {"symbol": symbol})
        price = self._get_json(f"{self._binance_base}/fapi/v1/ticker/price", {"symbol": symbol})
        bid = _finite_float(book.get("bidPrice"), "bidPrice")
        ask = _finite_float(book.get("askPrice"), "askPrice")
        last = _finite_float(price.get("price"), "price")
        funding = _finite_float(prem.get("lastFundingRate", 0.0), "lastFundingRate")
        return MarketQuote(symbol=symbol, bid=bid, ask=ask, last=last, timestamp_sec=now, funding_rate_8h=funding)

    def _fetch_bybit(self, symbol: str, now: float) -> MarketQuote:
        data = self._get_json(
            f"{self._bybit_base}/v5/market/tickers",
            {"category": "linear", "symbol": symbol},
        )
        if int(data.get("retCode", -1)) != 0:
            raise MarketDataUnavailable(f"Bybit retCode={data.get('retCode')}: {data.get('retMsg')}")
        items = ((data.get("result") or {}).get("list")) or []
        if not items or not isinstance(items[0], dict):
            raise MarketDataUnavailable(f"Bybit returned empty ticker list for {symbol}")
        row = items[0]
        bid = _finite_float(row.get("bid1Price"), "bid1Price")
        ask = _finite_float(row.get("ask1Price"), "ask1Price")
        last = _finite_float(row.get("lastPrice"), "lastPrice")
        funding = _finite_float(row.get("fundingRate", 0.0), "fundingRate")
        return MarketQuote(symbol=symbol, bid=bid, ask=ask, last=last, timestamp_sec=now, funding_rate_8h=funding)

    def _fetch_okx(self, symbol: str, now: float) -> MarketQuote:
        inst_id = to_okx_inst_id(symbol)
        ticker_doc = self._get_json(f"{self._okx_base}/api/v5/market/ticker", {"instId": inst_id})
        if str(ticker_doc.get("code", "-1")) != "0":
            raise MarketDataUnavailable(f"OKX ticker code={ticker_doc.get('code')}: {ticker_doc.get('msg')}")
        t_list = ticker_doc.get("data") or []
        if not t_list or not isinstance(t_list[0], dict):
            raise MarketDataUnavailable(f"OKX returned empty ticker for {inst_id}")
        t_row = t_list[0]

        fund_doc = self._get_json(f"{self._okx_base}/api/v5/public/funding-rate", {"instId": inst_id})
        if str(fund_doc.get("code", "-1")) != "0":
            raise MarketDataUnavailable(f"OKX funding code={fund_doc.get('code')}: {fund_doc.get('msg')}")
        f_list = fund_doc.get("data") or []
        if not f_list or not isinstance(f_list[0], dict):
            raise MarketDataUnavailable(f"OKX returned empty funding for {inst_id}")
        f_row = f_list[0]

        bid = _finite_float(t_row.get("bidPx"), "bidPx")
        ask = _finite_float(t_row.get("askPx"), "askPx")
        last = _finite_float(t_row.get("last"), "last")
        funding = _finite_float(f_row.get("fundingRate", 0.0), "fundingRate")
        return MarketQuote(symbol=symbol, bid=bid, ask=ask, last=last, timestamp_sec=now, funding_rate_8h=funding)

    def get_quote(self, venue: str, symbol: str) -> MarketQuote:
        v = str(venue).lower().strip()
        s = str(symbol).upper().strip()
        now = float(self._clock())
        key = (v, s)

        if self._cache_ttl > 0:
            with self._lock:
                cached = self._cache.get(key)
                if cached is not None and (now - cached[0]) <= self._cache_ttl:
                    return cached[1]

        if v == "binance":
            quote = self._fetch_binance(s, now)
        elif v == "bybit":
            quote = self._fetch_bybit(s, now)
        elif v == "okx":
            quote = self._fetch_okx(s, now)
        else:
            raise MarketDataUnavailable(f"Unsupported market data venue: '{v}'")

        if self._cache_ttl > 0:
            with self._lock:
                self._cache[key] = (now, quote)
        return quote

"""P6 tests: server-side market data provider parsing, TTL caching, and fail-closed errors."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from quant_guard.market.provider import (
    MarketDataUnavailable,
    PublicExchangeFeed,
    to_okx_inst_id,
)


class MarketDataTests(unittest.TestCase):
    def test_binance_bybit_okx_parsing_and_okx_symbol_mapping(self) -> None:
        self.assertEqual(to_okx_inst_id("BTCUSDT"), "BTC-USDT-SWAP")
        self.assertEqual(to_okx_inst_id("ETHUSDC"), "ETH-USDC-SWAP")
        self.assertEqual(to_okx_inst_id("SOL-USDT-SWAP"), "SOL-USDT-SWAP")

        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            path = request.url.path
            if path == "/fapi/v1/ticker/bookTicker":
                return httpx.Response(200, json={"symbol": "BTCUSDT", "bidPrice": "99990.5", "askPrice": "100009.5"})
            if path == "/fapi/v1/premiumIndex":
                return httpx.Response(200, json={"symbol": "BTCUSDT", "lastFundingRate": "0.00012"})
            if path == "/fapi/v1/ticker/price":
                return httpx.Response(200, json={"symbol": "BTCUSDT", "price": "100000.0"})
            if path == "/v5/market/tickers":
                return httpx.Response(
                    200,
                    json={
                        "retCode": 0,
                        "result": {
                            "list": [
                                {
                                    "symbol": "ETHUSDT",
                                    "bid1Price": "2999.0",
                                    "ask1Price": "3001.0",
                                    "lastPrice": "3000.0",
                                    "fundingRate": "0.0001",
                                }
                            ]
                        },
                    },
                )
            if path == "/api/v5/market/ticker":
                self.assertEqual(request.url.params.get("instId"), "SOL-USDT-SWAP")
                return httpx.Response(
                    200,
                    json={"code": "0", "data": [{"bidPx": "199.8", "askPx": "200.2", "last": "200.0"}]},
                )
            if path == "/api/v5/public/funding-rate":
                return httpx.Response(
                    200,
                    json={"code": "0", "data": [{"fundingRate": "-0.0002"}]},
                )
            return httpx.Response(404, json={"error": "unexpected"})

        now_box = [1_760_000_000.0]
        feed = PublicExchangeFeed(
            transport=httpx.MockTransport(handler),
            cache_ttl_sec=2.0,
            clock=lambda: now_box[0],
        )
        try:
            qb = feed.get_quote("binance", "BTCUSDT")
            self.assertAlmostEqual(qb.bid, 99990.5)
            self.assertAlmostEqual(qb.ask, 100009.5)
            self.assertAlmostEqual(qb.last, 100000.0)
            self.assertAlmostEqual(qb.funding_rate_8h, 0.00012)

            # TTL cache hit: no extra HTTP requests within 2s
            pre_calls = len(calls)
            now_box[0] += 1.0
            qb2 = feed.get_quote("binance", "BTCUSDT")
            self.assertEqual(len(calls), pre_calls)
            self.assertEqual(qb2.bid, qb.bid)

            # TTL cache expired: fetches again
            now_box[0] += 2.0
            feed.get_quote("binance", "BTCUSDT")
            self.assertGreater(len(calls), pre_calls)

            qy = feed.get_quote("bybit", "ETHUSDT")
            self.assertAlmostEqual(qy.last, 3000.0)
            self.assertAlmostEqual(qy.funding_rate_8h, 0.0001)

            qo = feed.get_quote("okx", "SOLUSDT")
            self.assertAlmostEqual(qo.last, 200.0)
            self.assertAlmostEqual(qo.funding_rate_8h, -0.0002)
        finally:
            feed.close()

    def test_timeout_500_and_malformed_raise_market_data_unavailable(self) -> None:
        # 500 error
        feed_500 = PublicExchangeFeed(
            transport=httpx.MockTransport(lambda req: httpx.Response(500, text="boom")),
            cache_ttl_sec=0.0,
        )
        try:
            with self.assertRaises(MarketDataUnavailable):
                feed_500.get_quote("binance", "BTCUSDT")
        finally:
            feed_500.close()

        # Timeout
        def raise_timeout(req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=req)

        feed_to = PublicExchangeFeed(transport=httpx.MockTransport(raise_timeout), cache_ttl_sec=0.0)
        try:
            with self.assertRaises(MarketDataUnavailable):
                feed_to.get_quote("bybit", "BTCUSDT")
        finally:
            feed_to.close()

        # Malformed / non-numeric response
        feed_bad = PublicExchangeFeed(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, content=json.dumps({"bidPrice": "NaN", "askPrice": "100"}).encode())
            ),
            cache_ttl_sec=0.0,
        )
        try:
            with self.assertRaises(MarketDataUnavailable):
                feed_bad.get_quote("binance", "BTCUSDT")
        finally:
            feed_bad.close()


if __name__ == "__main__":
    unittest.main()

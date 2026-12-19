/**
 * QuantGuard 8-Lock Pre-Trade Risk Firewall — Browser & Node JS Engine.
 *
 * Pure function with zero DOM dependencies and zero mutable globals.
 * Module format: UMD wrapper attaching `globalThis.QuantGuardEngine` (works in
 * browser `<script src>` AND Node ESM `import` / CJS `require`).
 *
 * MUST stay 100% in parity with `src/quant_guard/firewall/order_firewall.py`.
 * Verified by `scripts/gen_test_vectors.py` + `tests/js/run_vectors.mjs`.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.QuantGuardEngine = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function isFiniteNum(val) {
    return typeof val === "number" && Number.isFinite(val);
  }

  function coerceFloat(val, fieldName) {
    if (typeof val === "boolean" || val === null || val === undefined || val === "") {
      throw new Error(`Field '${fieldName}' must be a finite number`);
    }
    const n = Number(val);
    if (!Number.isFinite(n)) {
      throw new Error(`Field '${fieldName}' must be finite, got ${String(val)}`);
    }
    return n;
  }

  function coerceLeverage(val) {
    if (typeof val !== "number" || !Number.isInteger(val)) {
      throw new Error(`Field 'leverage' must be an integer, got ${typeof val}`);
    }
    if (val < 1 || val > 125) {
      throw new Error(`Field 'leverage' must be in [1, 125], got ${val}`);
    }
    return val;
  }

  function nowMs() {
    if (typeof performance !== "undefined" && typeof performance.now === "function") {
      return performance.now();
    }
    return Date.now();
  }

  /**
   * Evaluate an order intent against the QuantGuard 8-Lock Firewall.
   *
   * @param {object} policy - Policy dictionary matching `RiskPolicy.to_dict()`.
   * @param {object} input  - Intent + quote + account (absolute values matching Python).
   * @param {object} state  - `{ now, killSwitch, killReason, quarantinedActors, actorRecentOrders, globalRecentOrders, actorRollingNotional, recentOrderTimestamps }`.
   * @returns {object} FirewallDecision-compatible result object.
   */
  function evaluate(policy, input, state) {
    const t0 = nowMs();
    const p = policy || {};
    const st = state || {};
    const ts = st.now !== undefined && st.now !== null ? Number(st.now) : Date.now() / 1000;
    const rawIn = input || {};
    const rawQuote = rawIn.quote || {};
    const rawAcct = rawIn.account || {};

    // ------------------------------------------------------------------
    // PRE: Fail-Closed Input Sanitization (mirrors OrderFirewall._validate_inputs)
    // ------------------------------------------------------------------
    let req, quote, acct;
    try {
      if (!isFiniteNum(ts)) {
        throw new Error("Evaluation timestamp 'now' must be finite");
      }
      const venue = String(rawIn.venue ?? "").toLowerCase().trim();
      const symbol = String(rawIn.symbol ?? "").toUpperCase().trim();
      const side = String(rawIn.side ?? "").toUpperCase().trim();
      const orderType = String(rawIn.order_type ?? "limit").toLowerCase().trim();
      const marginMode = String(rawIn.margin_mode ?? "isolated").toLowerCase().trim();
      const reduceOnly = Boolean(rawIn.reduce_only);
      const actor = String(rawIn.actor ?? "agent:unknown").trim() || "agent:unknown";

      if (side !== "BUY" && side !== "SELL") {
        throw new Error(`Field 'side' must be BUY or SELL, got '${side}'`);
      }
      if (orderType !== "limit" && orderType !== "market") {
        throw new Error(`Field 'order_type' must be limit or market, got '${orderType}'`);
      }
      if (marginMode !== "isolated" && marginMode !== "cross") {
        throw new Error(`Field 'margin_mode' must be isolated or cross, got '${marginMode}'`);
      }

      const notionalUsd = coerceFloat(rawIn.notional_usd ?? 0, "notional_usd");
      const leverage = coerceLeverage(rawIn.leverage ?? 1);

      let stopLossPrice = null;
      if (rawIn.stop_loss_price !== null && rawIn.stop_loss_price !== undefined) {
        stopLossPrice = coerceFloat(rawIn.stop_loss_price, "stop_loss_price");
      }

      let limitPrice = null;
      if (rawIn.limit_price !== null && rawIn.limit_price !== undefined) {
        limitPrice = coerceFloat(rawIn.limit_price, "limit_price");
      }

      if (orderType === "limit" && !reduceOnly) {
        if (limitPrice === null || limitPrice <= 0) {
          throw new Error("Field 'limit_price' must be > 0 for non-reduce_only limit orders");
        }
      }

      let qBid, qAsk, qLast, qTs, qFunding, aEquity, aDailyPnl, aOpenNotional;
      if (!reduceOnly) {
        qBid = coerceFloat(rawQuote.bid ?? 0, "bid");
        qAsk = coerceFloat(rawQuote.ask ?? 0, "ask");
        qLast = coerceFloat(rawQuote.last ?? 0, "last");
        qTs = coerceFloat(rawQuote.timestamp_sec ?? ts, "timestamp_sec");
        qFunding = coerceFloat(rawQuote.funding_rate_8h ?? 0, "funding_rate_8h");
        if (qTs > ts + 5.0) {
          throw new Error(
            `Field 'timestamp_sec' is in the future (${(qTs - ts).toFixed(2)}s > +5.0s skew limit)`
          );
        }
        aEquity = coerceFloat(rawAcct.equity_usd ?? 10000, "equity_usd");
        aDailyPnl = coerceFloat(rawAcct.daily_pnl_pct ?? 0, "daily_pnl_pct");
        aOpenNotional = coerceFloat(rawAcct.open_notional_usd ?? 0, "open_notional_usd");
      } else {
        if (orderType === "limit" && limitPrice !== null) {
          qBid = coerceFloat(rawQuote.bid ?? 0, "bid");
          qAsk = coerceFloat(rawQuote.ask ?? 0, "ask");
        } else {
          qBid = rawQuote.bid !== null && rawQuote.bid !== undefined && typeof rawQuote.bid !== "boolean" ? Number(rawQuote.bid) : 0;
          qAsk = rawQuote.ask !== null && rawQuote.ask !== undefined && typeof rawQuote.ask !== "boolean" ? Number(rawQuote.ask) : 0;
          if (Number.isNaN(qBid) || Number.isNaN(qAsk)) throw new Error("Invalid quote bid/ask");
        }
        qLast = rawQuote.last !== null && rawQuote.last !== undefined && typeof rawQuote.last !== "boolean" ? Number(rawQuote.last) : 0;
        qTs = rawQuote.timestamp_sec !== null && rawQuote.timestamp_sec !== undefined && typeof rawQuote.timestamp_sec !== "boolean" ? Number(rawQuote.timestamp_sec) : 0;
        qFunding = rawQuote.funding_rate_8h !== null && rawQuote.funding_rate_8h !== undefined && typeof rawQuote.funding_rate_8h !== "boolean" ? Number(rawQuote.funding_rate_8h) : 0;
        aEquity = rawAcct.equity_usd !== null && rawAcct.equity_usd !== undefined && typeof rawAcct.equity_usd !== "boolean" ? Number(rawAcct.equity_usd) : 0;
        aDailyPnl = rawAcct.daily_pnl_pct !== null && rawAcct.daily_pnl_pct !== undefined && typeof rawAcct.daily_pnl_pct !== "boolean" ? Number(rawAcct.daily_pnl_pct) : 0;
        aOpenNotional = rawAcct.open_notional_usd !== null && rawAcct.open_notional_usd !== undefined && typeof rawAcct.open_notional_usd !== "boolean" ? Number(rawAcct.open_notional_usd) : 0;
      }

      req = {
        venue,
        symbol,
        side,
        order_type: orderType,
        notional_usd: notionalUsd,
        leverage,
        margin_mode: marginMode,
        reduce_only: reduceOnly,
        stop_loss_price: stopLossPrice,
        limit_price: limitPrice,
        actor,
      };
      quote = {
        symbol: String(rawQuote.symbol ?? symbol).toUpperCase().trim(),
        bid: qBid,
        ask: qAsk,
        last: qLast,
        timestamp_sec: qTs,
        funding_rate_8h: qFunding,
      };
      acct = {
        equity_usd: aEquity,
        daily_pnl_pct: aDailyPnl,
        open_notional_usd: aOpenNotional,
      };
    } catch (err) {
      const preLock = {
        lock_id: "PRE",
        name: "Input Sanitization",
        status: "FAIL",
        code: "INVALID_INPUT",
        detail: `Input validation failed: ${err && err.message ? err.message : String(err)}`,
      };
      const lat = Math.max(0.0, nowMs() - t0);
      return {
        action: "REJECT",
        reason_code: "INVALID_INPUT",
        message: preLock.detail,
        effective_leverage: 1,
        eval_latency_ms: lat,
        total_latency_ms: lat,
        latency_ms: lat,
        kill_switch_triggered: false,
        actor_rolling_notional_usd: 0,
        gross_open_notional_usd: 0,
        locks: [preLock],
      };
    }

    const mid = quote.bid > 0 && quote.ask > 0 ? (quote.bid + quote.ask) / 2.0 : 0.0;
    const ksActive = Boolean(st.killSwitch);
    const quarantinedMap = st.quarantinedActors || {};
    const actorQuarantined = Array.isArray(quarantinedMap)
      ? quarantinedMap.includes(req.actor)
      : Boolean(quarantinedMap[req.actor]);

    const actorRolling = Number(st.actorRollingNotional ?? 0);
    const grossOpenNotional = acct.open_notional_usd + (req.reduce_only ? 0 : req.notional_usd);

    const velWindow = Number(p.velocity_window_sec ?? 60);
    const velMax = Number(p.velocity_max_orders ?? 6);
    const velGlobalMax = Number(p.velocity_global_max_orders ?? 20);
    let actorRecent = 0;
    let globalRecent = 0;
    if (st.actorRecentOrders !== undefined && st.actorRecentOrders !== null) {
      actorRecent = Number(st.actorRecentOrders);
    } else if (Array.isArray(st.recentOrderTimestamps)) {
      actorRecent = st.recentOrderTimestamps.filter(t => ts - t <= velWindow).length;
    }
    if (st.globalRecentOrders !== undefined && st.globalRecentOrders !== null) {
      globalRecent = Number(st.globalRecentOrders);
    } else {
      globalRecent = actorRecent;
    }

    const maxLev = Number(p.max_leverage ?? 3);
    const maxOrderNotional = Number(p.max_order_notional_usd ?? 5000);
    const maxDailyLoss = Number(p.max_daily_loss_pct ?? 3.5);
    const maxGrossExposure = Number(p.max_gross_open_notional_usd ?? 15000);
    const rollingHitlThreshold = Number(p.actor_rolling_hitl_threshold_usd ?? 2500);
    const rollingHardCap = Number(p.actor_rolling_hard_cap_usd ?? 8000);
    const maxQuoteAge = Number(p.max_quote_age_sec ?? 10);
    const maxSpreadBps = Number(p.max_spread_bps ?? 35);
    const maxConflictPct = Number(p.max_last_mid_conflict_pct ?? 2.0);
    const minStopPct = Number(p.min_stop_distance_pct ?? 0.35);
    const maxStopPct = Number(p.max_stop_distance_pct ?? 18.0);
    const minLiqRatio = Number(p.min_liq_stop_buffer_ratio ?? 2.2);
    const mmr = Number(p.default_maint_margin_rate ?? 0.005);
    const liqFeeBuf = Number(p.liq_fee_slippage_buffer_pct ?? 0.30) / 100.0;
    const maxFundingPct = Number(p.max_abs_funding_8h_pct ?? 0.15);
    const maxLimitDevPct = Number(p.max_limit_deviation_pct ?? 3.0);
    const hitlThreshold = Number(p.hitl_approval_threshold_usd ?? 1000);
    const allowedVenues = Array.isArray(p.allowed_venues) ? p.allowed_venues : ["binance", "bybit", "okx"];
    const symbolWhitelist = Array.isArray(p.symbol_whitelist) ? p.symbol_whitelist : [];
    const requireIsolated = p.require_isolated_margin !== undefined ? Boolean(p.require_isolated_margin) : true;

    const locks = [];
    let firstFail = null;
    let effLev = req.leverage >= 1 ? Math.max(1, Math.min(req.leverage, maxLev)) : 1;
    let killTriggered = false;

    const pushLock = (lock_id, name, status, code, detail) => {
      const lk = { lock_id, name, status, code, detail };
      locks.push(lk);
      if (status === "FAIL" && firstFail === null) firstFail = lk;
    };

    // L0: Global Kill Switch & Per-Actor Quarantine
    if (ksActive) {
      if (req.reduce_only) {
        pushLock("L0", "Global Kill Switch", "PASS", "ESCAPE_HATCH_REDUCE_ONLY",
          "KILL_SWITCH active, but reduceOnly protective exit is ALWAYS permitted.");
      } else {
        pushLock("L0", "Global Kill Switch", "FAIL", "KILL_SWITCH_ACTIVE",
          `KILL_SWITCH engaged (${st.killReason || "manual"}); all position-increasing orders blocked.`);
      }
    } else if (actorQuarantined) {
      if (req.reduce_only) {
        pushLock("L0", "Global Kill Switch", "PASS", "ESCAPE_HATCH_REDUCE_ONLY",
          `Actor '${req.actor}' quarantined, but reduceOnly protective exit is ALWAYS permitted.`);
      } else {
        pushLock("L0", "Global Kill Switch", "FAIL", "ACTOR_QUARANTINED",
          `Actor '${req.actor}' is quarantined; position-increasing orders blocked.`);
      }
    } else {
      pushLock("L0", "Global Kill Switch", "PASS", "KILL_SWITCH_DISARMED",
        "System armed and accepting evaluated intents.");
    }

    // L1: Scope & Capital Caps
    if (!allowedVenues.includes(req.venue)) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "VENUE_NOT_ALLOWED",
        `Venue '${req.venue}' not in allowed list.`);
    } else if (!symbolWhitelist.includes(req.symbol)) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "SYMBOL_NOT_WHITELISTED",
        `Symbol '${req.symbol}' is outside the approved whitelist.`);
    } else if (req.side !== "BUY" && req.side !== "SELL") {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "INVALID_SIDE",
        `Order side must be BUY or SELL, got '${req.side}'.`);
    } else if (req.notional_usd <= 0) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "INVALID_NOTIONAL",
        "Order notional_usd must be strictly positive.");
    } else if (!req.reduce_only && req.notional_usd > maxOrderNotional) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "MAX_NOTIONAL_EXCEEDED",
        `Order notional $${req.notional_usd.toFixed(2)} exceeds hard cap $${maxOrderNotional.toFixed(2)}.`);
    } else if (!req.reduce_only && acct.daily_pnl_pct <= -maxDailyLoss) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "DAILY_LOSS_LIMIT_BREACHED",
        `Daily PnL ${acct.daily_pnl_pct.toFixed(2)}% breached -${maxDailyLoss.toFixed(2)}% drawdown breaker.`);
    } else if (!req.reduce_only && grossOpenNotional > maxGrossExposure) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "MAX_GROSS_EXPOSURE_EXCEEDED",
        `Gross exposure $${grossOpenNotional.toFixed(2)} exceeds cap $${maxGrossExposure.toFixed(2)}.`);
    } else if (!req.reduce_only && (actorRolling + req.notional_usd) > rollingHardCap) {
      pushLock("L1", "Scope & Capital Caps", "FAIL", "ACTOR_ROLLING_CAP_EXCEEDED",
        `Actor '${req.actor}' rolling notional $${(actorRolling + req.notional_usd).toFixed(2)} exceeds hard cap $${rollingHardCap.toFixed(2)}.`);
    } else {
      pushLock("L1", "Scope & Capital Caps", "PASS", "SCOPE_AND_CAPS_OK",
        `${req.venue.toUpperCase()} ${req.symbol} $${req.notional_usd.toFixed(2)} within capital & drawdown limits.`);
    }

    // L2: Quote Integrity Guard (includes spread bps!)
    if (req.reduce_only) {
      pushLock("L2", "Quote Integrity Guard", "BYPASS", "REDUCE_ONLY_BYPASS",
        "Protective reduceOnly exits bypass dirty-quote & spread blocks.");
    } else if (quote.bid <= 0 || quote.ask <= 0 || quote.ask < quote.bid || quote.last <= 0) {
      pushLock("L2", "Quote Integrity Guard", "FAIL", "INVALID_QUOTE",
        "Bid/ask/last prices must be positive and non-crossed.");
    } else {
      const ageSec = Math.max(0.0, ts - quote.timestamp_sec);
      const spreadBps = ((quote.ask - quote.bid) / mid) * 10000.0;
      const conflictPct = (Math.abs(quote.last - mid) / mid) * 100.0;
      if (ageSec > maxQuoteAge) {
        pushLock("L2", "Quote Integrity Guard", "FAIL", "STALE_QUOTE",
          `Quote age ${ageSec.toFixed(2)}s exceeds max ${maxQuoteAge.toFixed(1)}s.`);
      } else if (spreadBps > maxSpreadBps) {
        pushLock("L2", "Quote Integrity Guard", "FAIL", "SPREAD_TOO_WIDE",
          `Bid-ask spread ${spreadBps.toFixed(1)} bps exceeds cap ${maxSpreadBps.toFixed(1)} bps.`);
      } else if (conflictPct > maxConflictPct) {
        pushLock("L2", "Quote Integrity Guard", "FAIL", "DIRTY_QUOTE_CONFLICT",
          `Last vs mid divergence ${conflictPct.toFixed(2)}% exceeds ${maxConflictPct.toFixed(2)}% dirty-quote threshold.`);
      } else {
        pushLock("L2", "Quote Integrity Guard", "PASS", "QUOTE_HEALTHY",
          `Age ${ageSec.toFixed(2)}s, spread ${spreadBps.toFixed(1)} bps, last/mid delta ${conflictPct.toFixed(2)}%.`);
      }
    }

    // L3: Isolated-Only Margin & Hard Leverage Ceiling
    if (req.reduce_only) {
      pushLock("L3", "Margin & Leverage Ceiling", "BYPASS", "REDUCE_ONLY_BYPASS",
        "Reduce-only exit does not increase leverage.");
    } else if (requireIsolated && req.margin_mode !== "isolated") {
      pushLock("L3", "Margin & Leverage Ceiling", "FAIL", "CROSS_MARGIN_FORBIDDEN",
        `Margin mode '${req.margin_mode}' forbidden; AI agents restricted to ISOLATED margin.`);
    } else if (req.leverage < 1 || req.leverage > maxLev) {
      pushLock("L3", "Margin & Leverage Ceiling", "FAIL", "LEVERAGE_CAP_EXCEEDED",
        `Requested ${req.leverage}x exceeds hard policy ceiling ${maxLev}x.`);
    } else {
      effLev = req.leverage;
      pushLock("L3", "Margin & Leverage Ceiling", "PASS", "ISOLATED_LEVERAGE_OK",
        `Isolated margin at ${req.leverage}x (ceiling ${maxLev}x).`);
    }

    // L4: Mandatory Stop-Loss, Stop Direction & Fee-Aware Liq Buffer
    const entryRef = (req.order_type === "limit" && req.limit_price !== null && req.limit_price > 0)
      ? req.limit_price
      : (mid > 0 ? mid : quote.last);

    if (req.reduce_only) {
      pushLock("L4", "Stop-Loss & Liq Buffer", "BYPASS", "REDUCE_ONLY_BYPASS",
        "Exit order does not require new protective stop-loss.");
    } else if (req.stop_loss_price === null || req.stop_loss_price <= 0) {
      pushLock("L4", "Stop-Loss & Liq Buffer", "FAIL", "STOP_LOSS_REQUIRED",
        "Opening orders MUST carry a valid server-side stop_loss_price.");
    } else if (entryRef <= 0) {
      pushLock("L4", "Stop-Loss & Liq Buffer", "FAIL", "INVALID_ENTRY_REFERENCE",
        "Cannot compute stop distance without valid reference price.");
    } else if ((req.side === "BUY" && req.stop_loss_price >= entryRef) ||
               (req.side === "SELL" && req.stop_loss_price <= entryRef)) {
      pushLock("L4", "Stop-Loss & Liq Buffer", "FAIL", "INVALID_STOP_DIRECTION",
        `Stop-loss ${req.stop_loss_price} is on the wrong side of ${req.side} entry ref ${entryRef.toFixed(4)}.`);
    } else {
      const stopDistPct = (Math.abs(entryRef - req.stop_loss_price) / entryRef) * 100.0;
      if (stopDistPct < minStopPct) {
        pushLock("L4", "Stop-Loss & Liq Buffer", "FAIL", "STOP_TOO_TIGHT",
          `Stop distance ${stopDistPct.toFixed(2)}% below min ${minStopPct.toFixed(2)}%.`);
      } else if (stopDistPct > maxStopPct) {
        pushLock("L4", "Stop-Loss & Liq Buffer", "FAIL", "STOP_TOO_WIDE",
          `Stop distance ${stopDistPct.toFixed(2)}% exceeds max ${maxStopPct.toFixed(2)}%.`);
      } else {
        let chosenLev = null;
        let chosenRatio = 0.0;
        for (let cand = effLev; cand >= 1; cand--) {
          const liqDistPct = Math.max(0.0, (1.0 / cand) - mmr - liqFeeBuf) * 100.0;
          const ratio = liqDistPct / stopDistPct;
          if (ratio >= minLiqRatio) {
            chosenLev = cand;
            chosenRatio = ratio;
            break;
          }
        }
        if (chosenLev === null) {
          const liq1x = Math.max(0.0, 1.0 - mmr - liqFeeBuf) * 100.0;
          pushLock("L4", "Stop-Loss & Liq Buffer", "FAIL", "LIQUIDATION_BUFFER_INSUFFICIENT",
            `Even at 1x, liq/stop ratio ${(liq1x / stopDistPct).toFixed(2)}x < required ${minLiqRatio.toFixed(1)}x.`);
        } else if (chosenLev < effLev) {
          const origLev = effLev;
          effLev = chosenLev;
          pushLock("L4", "Stop-Loss & Liq Buffer", "WARN", "LEVERAGE_AUTO_STEPDOWN",
            `Stop ${stopDistPct.toFixed(2)}% too close to ${origLev}x liq; auto-stepped leverage down ${origLev}x -> ${chosenLev}x (liq/stop buffer ${chosenRatio.toFixed(2)}x >= ${minLiqRatio.toFixed(1)}x).`);
        } else {
          pushLock("L4", "Stop-Loss & Liq Buffer", "PASS", "STOP_AND_LIQ_BUFFER_OK",
            `Stop distance ${stopDistPct.toFixed(2)}% with ${effLev}x isolated liq/stop buffer ${chosenRatio.toFixed(2)}x >= ${minLiqRatio.toFixed(1)}x.`);
        }
      }
    }

    // L5: Funding Bleed Guard
    const fundingPct = quote.funding_rate_8h * 100.0;
    if (req.reduce_only) {
      pushLock("L5", "Funding Bleed Guard", "BYPASS", "REDUCE_ONLY_BYPASS",
        "Reduce-only exit allowed regardless of crowded funding.");
    } else if ((req.side === "BUY" && fundingPct > maxFundingPct) ||
               (req.side === "SELL" && fundingPct < -maxFundingPct)) {
      pushLock("L5", "Funding Bleed Guard", "FAIL", "EXTREME_FUNDING_BLEED",
        `Crowded 8h funding ${fundingPct.toFixed(3)}% penalizes ${req.side} (threshold ±${maxFundingPct.toFixed(2)}%/8h).`);
    } else {
      pushLock("L5", "Funding Bleed Guard", "PASS", "FUNDING_NORMAL",
        `8h funding ${fundingPct.toFixed(4)}% within safe carry bounds.`);
    }

    // L6: Fat-Finger & Velocity Breaker (Global Storm vs Per-Actor Quarantine)
    let fatFingerFail = false;
    if (req.order_type === "limit" && req.limit_price !== null && mid > 0) {
      const devPct = (Math.abs(req.limit_price - mid) / mid) * 100.0;
      if (devPct > maxLimitDevPct) {
        fatFingerFail = true;
        pushLock("L6", "Velocity & Fat-Finger", "FAIL", "FAT_FINGER_PRICE_DEVIATION",
          `Limit price ${req.limit_price.toFixed(4)} deviates ${devPct.toFixed(2)}% from mid ${mid.toFixed(4)} (cap ${maxLimitDevPct.toFixed(1)}%).`);
      }
    }
    if (!fatFingerFail) {
      if (req.reduce_only) {
        pushLock("L6", "Velocity & Fat-Finger", "PASS", "REDUCE_ONLY_VELOCITY_EXEMPT",
          "Protective reduceOnly exits exempt from open-order velocity cap.");
      } else if (globalRecent >= velGlobalMax) {
        killTriggered = Boolean(p.velocity_auto_kill_on_trip ?? true);
        pushLock("L6", "Velocity & Fat-Finger", "FAIL", "VELOCITY_BREAKER_TRIPPED",
          `scope=global runaway order storm: ${globalRecent} recent orders >= cap ${velGlobalMax}/${Math.round(velWindow)}s. Global KILL_SWITCH auto-engaged.`);
      } else if (actorRecent >= velMax) {
        pushLock("L6", "Velocity & Fat-Finger", "FAIL", "VELOCITY_BREAKER_TRIPPED",
          `scope=actor runaway loop for '${req.actor}': ${actorRecent} recent orders >= cap ${velMax}/${Math.round(velWindow)}s. Actor quarantined.`);
      } else {
        pushLock("L6", "Velocity & Fat-Finger", "PASS", "VELOCITY_AND_PRICE_OK",
          `Actor window ${actorRecent}/${velMax}, global ${globalRecent}/${velGlobalMax} in ${Math.round(velWindow)}s; price within bounds.`);
      }
    }

    // L7: HITL Approval Gate (single-order & per-actor rolling)
    if (req.reduce_only) {
      pushLock("L7", "HITL Approval Gate", "BYPASS", "REDUCE_ONLY_NO_HITL",
        "Protective exits execute without human approval delay.");
    } else if (firstFail !== null) {
      pushLock("L7", "HITL Approval Gate", "BYPASS", "SKIPPED_AFTER_REJECT",
        `Skipped because earlier lock rejected (${firstFail.code}).`);
    } else if (req.actor.startsWith("agent:") && req.notional_usd > hitlThreshold) {
      pushLock("L7", "HITL Approval Gate", "HOLD", "HITL_APPROVAL_REQUIRED",
        `AI agent order $${req.notional_usd.toFixed(2)} exceeds HITL threshold $${hitlThreshold.toFixed(2)}; queued for human TOTP approval.`);
    } else if (req.actor.startsWith("agent:") && (actorRolling + req.notional_usd) > rollingHitlThreshold) {
      pushLock("L7", "HITL Approval Gate", "HOLD", "HITL_ROLLING_NOTIONAL_REQUIRED",
        `Actor '${req.actor}' rolling notional $${(actorRolling + req.notional_usd).toFixed(2)} exceeds rolling HITL threshold $${rollingHitlThreshold.toFixed(2)}; queued for human TOTP approval.`);
    } else {
      pushLock("L7", "HITL Approval Gate", "PASS", "BELOW_HITL_THRESHOLD",
        `Notional $${req.notional_usd.toFixed(2)} <= HITL threshold $${hitlThreshold.toFixed(2)} (or human actor).`);
    }

    const holdLock = locks.find(l => l.status === "HOLD") || null;
    let action = "ALLOW";
    let reason_code = "ALL_LOCKS_PASSED";
    let message = "Order cleared all 8 fail-closed risk locks.";

    if (firstFail !== null) {
      action = "REJECT";
      reason_code = firstFail.code;
      message = firstFail.detail;
    } else if (holdLock !== null) {
      action = "HOLD_FOR_HUMAN_APPROVAL";
      reason_code = holdLock.code;
      message = holdLock.detail;
    } else if (req.reduce_only && (ksActive || actorQuarantined)) {
      action = "ALLOW_REDUCE_ONLY_ESCAPE";
      reason_code = "ESCAPE_HATCH_REDUCE_ONLY";
      message = ksActive
        ? "Protective reduceOnly exit permitted through active KILL_SWITCH."
        : `Protective reduceOnly exit permitted for quarantined actor '${req.actor}'.`;
    } else if (effLev < req.leverage) {
      reason_code = "ALLOW_WITH_LEVERAGE_STEPDOWN";
      message = `Order cleared 8-Lock Firewall with leverage auto-stepped down ${req.leverage}x -> ${effLev}x.`;
    }

    const lat = Math.max(0.0, nowMs() - t0);
    return {
      action,
      reason_code,
      message,
      effective_leverage: effLev,
      eval_latency_ms: lat,
      total_latency_ms: lat,
      latency_ms: lat,
      kill_switch_triggered: killTriggered,
      actor_rolling_notional_usd: Math.round(actorRolling * 10000) / 10000,
      gross_open_notional_usd: Math.round(grossOpenNotional * 10000) / 10000,
      locks,
    };
  }

  return { evaluate };
});

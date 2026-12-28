"""Model router: free providers in order, with shared circuit breakers, shared token buckets,
a shared per-raid time budget (45s), retries, JSON validation, and an offline engine fallback."""
import json
import os
import random
import re
import threading
import time
import urllib.error
import urllib.request

DEFAULT_DEADLINE_S = 45.0
DEFAULT_CALL_TIMEOUT_S = 14.0
BUDGET_RESERVE_S = 1.2


class ProviderError(Exception):
    def __init__(self, msg, retryable=True):
        super().__init__(msg)
        self.retryable = retryable


class Breaker:
    def __init__(self, threshold=3, cooldown=60.0):
        self.threshold, self.cooldown = threshold, cooldown
        self.fails, self.opened = 0, 0.0
        self.lock = threading.Lock()

    def allow(self):
        with self.lock:
            return self.fails < self.threshold or time.time() - self.opened > self.cooldown

    def ok(self):
        with self.lock:
            self.fails = 0

    def fail(self):
        with self.lock:
            self.fails += 1
            if self.fails >= self.threshold:
                self.opened = time.time()

    def trip(self):
        with self.lock:
            self.fails = self.threshold
            self.opened = time.time()

    @property
    def state(self):
        return "open" if not self.allow() else ("half-open" if self.fails >= self.threshold else "closed")


class Bucket:
    """Token bucket shared across raids so concurrent demos cannot burn a provider's free quota."""

    def __init__(self, rate_per_min):
        self.cap = float(rate_per_min)
        self.tokens = self.cap
        self.rate = rate_per_min / 60.0
        self.t = time.time()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = time.time()
            self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate)
            self.t = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False


def _post(url, body, headers, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise ProviderError("HTTP %d" % e.code, retryable=e.code in (408, 409, 425, 429, 500, 502, 503, 504))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ProviderError("network: %s" % type(e).__name__, retryable=False)


class OpenAICompat:
    def __init__(self, name, base, model, key_env, rpm=20, extra=None, max_conc=2):
        self.name, self.base, self.model, self.key_env, self.extra = name, base, model, key_env, extra or {}
        self.breaker, self.bucket = Breaker(), Bucket(rpm)
        self.sem = threading.Semaphore(max_conc)

    @property
    def available(self):
        return bool(os.environ.get(self.key_env))

    def complete(self, system, user, timeout, max_tokens=480, response_format=None):
        payload = {**self.extra, "model": self.model, "temperature": 0.2, "max_tokens": max_tokens,
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if response_format is not None and self.name == "local-openai":
            payload["response_format"] = response_format
        d = _post(self.base + "/chat/completions", payload,
                  {"Authorization": "Bearer " + os.environ[self.key_env]}, timeout)
        try:
            return d["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ProviderError("bad response shape")


class Cohere:
    name, model, key_env = "cohere", "command-a-03-2025", "COHERE_API_KEY"

    def __init__(self):
        self.breaker, self.bucket = Breaker(), Bucket(10)
        self.sem = threading.Semaphore(2)

    @property
    def available(self):
        return bool(os.environ.get(self.key_env))

    def complete(self, system, user, timeout, max_tokens=480):
        d = _post("https://api.cohere.com/v2/chat",
                  {"model": self.model, "temperature": 0.2, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
                  {"Authorization": "Bearer " + os.environ[self.key_env]}, timeout)
        try:
            return "".join(c.get("text", "") for c in d["message"]["content"])
        except (KeyError, TypeError):
            raise ProviderError("bad response shape")


_SHARED_LOCK = threading.Lock()
_SHARED_PROVIDERS = None


def default_providers():
    """Return process-wide shared provider instances so circuit breakers and rate buckets are shared across raids."""
    global _SHARED_PROVIDERS
    with _SHARED_LOCK:
        if _SHARED_PROVIDERS is None:
            _SHARED_PROVIDERS = [
                OpenAICompat("local-openai", os.environ.get("LOCAL_LLM_URL", "http://127.0.0.1:8099/v1"), os.environ.get("LOCAL_LLM_MODEL", "qwen2.5-3b-instruct"), "LOCAL_LLM_URL", rpm=120, max_conc=2),
                OpenAICompat("gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash-lite", "GEMINI_API_KEY", rpm=15, max_conc=3),
                OpenAICompat("sambanova", "https://api.sambanova.ai/v1", "Meta-Llama-3.3-70B-Instruct", "SAMBANOVA_API_KEY", rpm=20, max_conc=2),
                OpenAICompat("siliconflow", "https://api.siliconflow.com/v1", "Qwen/Qwen2.5-7B-Instruct", "SILICONFLOW_API_KEY", rpm=20, max_conc=2),
                OpenAICompat("zai", "https://api.z.ai/api/paas/v4", "glm-4.5-flash", "ZAI_API_KEY", rpm=30, extra={"thinking": {"type": "disabled"}}, max_conc=2),
                Cohere(),
                OpenAICompat("openrouter", "https://openrouter.ai/api/v1", "nvidia/nemotron-3.5-lightning:free", "OPENROUTER_API_KEY", rpm=10, max_conc=2),
            ]
        return list(_SHARED_PROVIDERS)


def extract_json(text):
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError("no JSON object in reply")
    return json.loads(m.group(0))


class Chaos:
    """Fault injector used by tests, the eval harness and the demo's chaos slider."""

    def __init__(self, rate=0.0, seed=None):
        self.rate = rate
        self.rnd = random.Random(seed)

    def maybe(self):
        if self.rate <= 0 or self.rnd.random() >= self.rate:
            return None
        return self.rnd.choice(["timeout", "429", "garbled"])


def _complete_with_hard_deadline(provider, system, user, call_timeout, hard_wait, max_tokens=480, response_format=None):
    """Run provider.complete on a daemon thread and abandon it if hard_wait expires."""
    box = {}
    def _worker():
        try:
            try:
                box["res"] = provider.complete(system, user, timeout=call_timeout, max_tokens=max_tokens, response_format=response_format)
            except TypeError:
                try:
                    box["res"] = provider.complete(system, user, timeout=call_timeout, max_tokens=max_tokens)
                except TypeError:
                    box["res"] = provider.complete(system, user, timeout=call_timeout)
        except Exception as exc:
            box["err"] = exc
    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=max(0.05, hard_wait))
    if t.is_alive():
        raise ProviderError("hard deadline exceeded (%.1fs)" % hard_wait, retryable=False)
    if "err" in box:
        raise box["err"]
    return box.get("res", "")


class Router:
    def __init__(self, mode="offline", chaos=0.0, seed=None, emit=None, providers=None, max_calls=18, deadline_s=DEFAULT_DEADLINE_S, deadline=None, call_timeout=DEFAULT_CALL_TIMEOUT_S):
        self.mode = mode
        self.chaos = Chaos(chaos, seed)
        self.emit = emit or (lambda *a, **k: None)
        self.providers = list(providers) if providers is not None else (default_providers() if mode == "live" else [])
        self.max_calls = max_calls
        self.deadline_s = float(deadline_s)
        self.call_timeout = float(call_timeout)
        self.deadline = float(deadline) if deadline is not None else (time.time() + self.deadline_s)
        self.lock = threading.Lock()
        self.live_dead = False
        self.stats = {"model_calls": 0, "live_answers": 0, "retries": 0, "fallbacks": 0, "invalid_json": 0, "injected_faults": 0, "offline_answers": 0}

    def remaining_s(self):
        return max(0.0, self.deadline - time.time())

    def _bump(self, k):
        with self.lock:
            self.stats[k] += 1

    def ask(self, agent, task, system, user, validate, offline_fn, timeout=None, max_tokens=None, response_format=None):
        timeout = self.call_timeout if timeout is None else timeout
        avail = [p for p in self.providers if p.available]
        if self.mode == "offline" or not avail or self.live_dead:
            if self.live_dead and self.mode == "live":
                self._bump("fallbacks")
                self._bump("offline_answers")
                self.emit(agent, "fallback", "Live providers unavailable; switched immediately to offline engine", {"provider": "offline", "fast_fail": True})
                return offline_fn(), {"provider": "offline", "attempts": 0}
            attempts = 0
            for _ in range(3):
                attempts += 1
                fault = self.chaos.maybe()
                if not fault:
                    break
                self._bump("injected_faults")
                self._bump("retries")
                self.emit(agent, "retry", "Simulated %s on %s; retrying on offline engine" % (fault, task), {"fault": fault})
            self._bump("offline_answers")
            return offline_fn(), {"provider": "offline", "attempts": attempts}

        attempts = 0
        for idx, p in enumerate(avail):
            if not p.breaker.allow():
                self.emit(agent, "fallback", "Skipping %s (circuit breaker open)" % p.name, {"provider": p.name})
                continue
            if self.remaining_s() <= BUDGET_RESERVE_S + 0.5:
                self.emit(agent, "fallback", "Shared raid time budget (%.0fs) exhausted; using offline engine" % self.deadline_s)
                self._bump("fallbacks")
                self._bump("offline_answers")
                return offline_fn(), {"provider": "offline", "attempts": attempts}
            for tries in range(3):
                rem = self.remaining_s()
                if rem <= BUDGET_RESERVE_S + 0.5:
                    self.emit(agent, "fallback", "Shared raid time budget (%.0fs) exhausted; using offline engine" % self.deadline_s)
                    self._bump("fallbacks")
                    self._bump("offline_answers")
                    return offline_fn(), {"provider": "offline", "attempts": attempts}
                with self.lock:
                    if self.stats["model_calls"] >= self.max_calls:
                        self.emit(agent, "fallback", "Call budget reached; using offline engine")
                        self.stats["fallbacks"] += 1
                        self.stats["offline_answers"] += 1
                        return offline_fn(), {"provider": "offline", "attempts": attempts}
                if not p.bucket.take():
                    self.emit(agent, "fallback", "%s rate bucket empty; trying next provider" % p.name, {"provider": p.name})
                    break
                with self.lock:
                    self.stats["model_calls"] += 1
                attempts += 1
                try:
                    fault = self.chaos.maybe()
                    if fault:
                        self._bump("injected_faults")
                        if fault == "garbled":
                            raw = "{not valid json"
                        else:
                            raise ProviderError("injected " + fault, retryable=True)
                    else:
                        sem = getattr(p, "sem", None)
                        acquired = sem.acquire(timeout=min(12.0, max(0.5, rem - BUDGET_RESERVE_S))) if sem else True
                        if not acquired:
                            raise ProviderError("concurrency limit wait timeout", retryable=True)
                        try:
                            rem2 = self.remaining_s()
                            hard_wait = min(timeout, max(0.2, rem2 - BUDGET_RESERVE_S))
                            call_timeout = max(0.5, hard_wait)
                            mt = max_tokens if max_tokens is not None else (240 if task == "note" else 480)
                            raw = _complete_with_hard_deadline(p, system, user, call_timeout, hard_wait, max_tokens=mt, response_format=response_format)
                        finally:
                            if sem and acquired:
                                sem.release()
                    obj = extract_json(raw)
                    validate(obj)
                    p.breaker.ok()
                    self._bump("live_answers")
                    return obj, {"provider": p.name, "attempts": attempts}
                except (ValueError, KeyError, TypeError, AttributeError) as e:
                    self._bump("invalid_json")
                    self.emit(agent, "retry", "%s returned invalid JSON for %s (%s)" % (p.name, task, e), {"provider": p.name})
                    if tries < 2 and self.remaining_s() > BUDGET_RESERVE_S + 1.0:
                        self._bump("retries")
                        continue
                    p.breaker.fail()
                    break
                except ProviderError as e:
                    if any(code in str(e) for code in ("HTTP 401", "HTTP 402", "HTTP 403")):
                        p.breaker.trip()
                    else:
                        p.breaker.fail()
                    self.emit(agent, "retry", "%s failed on %s: %s" % (p.name, task, e), {"provider": p.name})
                    if e.retryable and tries < 1 and self.remaining_s() > 3.0:
                        self._bump("retries")
                        time.sleep(min(1.2, self.remaining_s() / 10.0))
                        continue
                    break
            if idx < len(avail) - 1:
                self._bump("fallbacks")
                self.emit(agent, "fallback", "Falling back from %s to %s" % (p.name, avail[idx + 1].name), {"from": p.name, "to": avail[idx + 1].name})

        if not any(p.breaker.allow() for p in avail):
            self.live_dead = True
        self._bump("fallbacks")
        self._bump("offline_answers")
        self.emit(agent, "fallback", "All live providers unavailable; switched immediately to offline engine", {"provider": "offline", "fast_fail": self.live_dead})
        return offline_fn(), {"provider": "offline", "attempts": attempts}

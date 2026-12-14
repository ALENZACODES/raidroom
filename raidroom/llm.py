"""Model router: free providers in order, with timeouts, retries, circuit breakers, JSON validation and an
offline engine as the last stop so a run always finishes."""
import json
import os
import random
import re
import threading
import time
import urllib.error
import urllib.request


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

    @property
    def state(self):
        return "open" if not self.allow() else ("half-open" if self.fails >= self.threshold else "closed")


class Bucket:
    """Token bucket so one busy demo cannot burn a provider's free quota."""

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
    def __init__(self, name, base, model, key_env, rpm=20, extra=None):
        self.name, self.base, self.model, self.key_env, self.extra = name, base, model, key_env, extra or {}
        self.breaker, self.bucket = Breaker(), Bucket(rpm)

    @property
    def available(self):
        return bool(os.environ.get(self.key_env))

    def complete(self, system, user, timeout):
        d = _post(self.base + "/chat/completions",
                  {**self.extra, "model": self.model, "temperature": 0.2, "max_tokens": 900,
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
                  {"Authorization": "Bearer " + os.environ[self.key_env]}, timeout)
        try:
            return d["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ProviderError("bad response shape")


class Cohere:
    name, model, key_env = "cohere", "command-a-03-2025", "COHERE_API_KEY"

    def __init__(self):
        self.breaker, self.bucket = Breaker(), Bucket(10)

    @property
    def available(self):
        return bool(os.environ.get(self.key_env))

    def complete(self, system, user, timeout):
        d = _post("https://api.cohere.com/v2/chat",
                  {"model": self.model, "temperature": 0.2, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
                  {"Authorization": "Bearer " + os.environ[self.key_env]}, timeout)
        try:
            return "".join(c.get("text", "") for c in d["message"]["content"])
        except (KeyError, TypeError):
            raise ProviderError("bad response shape")


def default_providers():
    return [
        Cohere(),
        OpenAICompat("zai", "https://api.z.ai/api/paas/v4", "glm-4.5-flash", "ZAI_API_KEY", rpm=10, extra={"thinking": {"type": "disabled"}}),
        OpenAICompat("openrouter", "https://openrouter.ai/api/v1", "nvidia/nemotron-3.5-lightning:free", "OPENROUTER_API_KEY", rpm=10),
    ]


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


class Router:
    def __init__(self, mode="offline", chaos=0.0, seed=None, emit=None, providers=None, max_calls=12, deadline_s=45.0):
        self.mode = mode
        self.providers = [p for p in (providers if providers is not None else default_providers()) if p.available] if mode == "live" else []
        self.chaos = Chaos(chaos, seed)
        self.emit = emit or (lambda *a, **k: None)
        self.calls = 0
        self.max_calls = max_calls
        self.deadline = time.time() + deadline_s
        self.budget_noted = False
        self.stats = {"model_calls": 0, "retries": 0, "fallbacks": 0, "invalid_json": 0, "injected_faults": 0, "offline_answers": 0}

    def _attempt(self, name, fn):
        fault = self.chaos.maybe()
        if fault:
            self.stats["injected_faults"] += 1
            if fault == "timeout":
                raise ProviderError("injected timeout")
            if fault == "429":
                raise ProviderError("injected HTTP 429")
            return "here are my thoughts {not json"
        return fn()

    def ask(self, agent, task, system, user, validate, offline_answer, timeout=15.0):
        """Return (obj, meta). validate(obj) raises ValueError on bad shape. offline_answer() builds the template answer."""
        chain = [(p.name, p) for p in self.providers if p.breaker.allow()] + [("offline", None)]
        for name, p in chain:
            if name != "offline" and (self.calls >= self.max_calls or time.time() > self.deadline):
                if not self.budget_noted:
                    self.budget_noted = True
                    self.emit(agent, "budget", "model budget used up, switching to offline engine")
                continue
            if p is not None and not p.bucket.take():
                self.emit(agent, "ratelimit", "%s local rate limit reached, skipping" % name)
                continue
            for attempt in range(3):
                t0 = time.time()
                try:
                    if p is None:
                        raw = self._attempt(name, lambda: json.dumps(offline_answer()))
                    else:
                        self.calls += 1
                        self.stats["model_calls"] += 1
                        raw = self._attempt(name, lambda: p.complete(system, user, timeout))
                    try:
                        obj = extract_json(raw)
                        validate(obj)
                    except (ValueError, KeyError, TypeError) as e:
                        self.stats["invalid_json"] += 1
                        raise ProviderError("invalid output: %s" % str(e)[:80])
                    if p is not None:
                        p.breaker.ok()
                    else:
                        self.stats["offline_answers"] += 1
                    return obj, {"provider": name, "model": getattr(p, "model", "rules"), "ms": int((time.time() - t0) * 1000), "attempt": attempt + 1}
                except ProviderError as e:
                    if p is not None:
                        p.breaker.fail()
                    self.emit(agent, "retry", "%s %s failed (%s), attempt %d of 3" % (task, name, e, attempt + 1))
                    self.stats["retries"] += 1
                    if not e.retryable or (p is not None and not p.breaker.allow()):
                        break
                    time.sleep(min(2.0, 0.15 * (2 ** attempt)) * (0.5 + random.random()) if p is not None else 0.01)
            self.stats["fallbacks"] += 1
            self.emit(agent, "fallback", "%s gave up on %s, trying next provider" % (task, name))
        # offline engine can only fail under chaos 3 times in a row; final guaranteed answer without chaos
        obj = offline_answer()
        self.stats["offline_answers"] += 1
        return obj, {"provider": "offline", "model": "rules", "ms": 0, "attempt": 4}

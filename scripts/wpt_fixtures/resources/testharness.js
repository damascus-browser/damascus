/* Minimal W3C Web Platform Tests (WPT)-compatible testharness.js for offline deterministic runner. */
(function (global) {
  "use strict";

  const tests = [];
  let pendingAsync = 0;
  let completionFired = false;
  const completionCallbacks = [];
  let setupDone = false;

  function AssertionError(msg) {
    this.name = "AssertionError";
    this.message = String(msg || "assertion failed");
  }
  AssertionError.prototype = Object.create(Error.prototype);

  function formatVal(v) {
    try {
      if (typeof v === "string") return JSON.stringify(v);
      if (v === undefined) return "undefined";
      if (v === null) return "null";
      if (typeof v === "object") return JSON.stringify(v);
      return String(v);
    } catch (_) {
      return String(v);
    }
  }

  function assert_true(actual, desc) {
    if (actual !== true) {
      throw new AssertionError((desc ? desc + ": " : "") + "expected true, got " + formatVal(actual));
    }
  }

  function assert_false(actual, desc) {
    if (actual !== false) {
      throw new AssertionError((desc ? desc + ": " : "") + "expected false, got " + formatVal(actual));
    }
  }

  function assert_equals(actual, expected, desc) {
    if (!Object.is(actual, expected)) {
      throw new AssertionError(
        (desc ? desc + ": " : "") + "expected " + formatVal(expected) + ", got " + formatVal(actual)
      );
    }
  }

  function assert_not_equals(actual, unexpected, desc) {
    if (Object.is(actual, unexpected)) {
      throw new AssertionError(
        (desc ? desc + ": " : "") + "expected value not equal to " + formatVal(unexpected)
      );
    }
  }

  function assert_array_equals(actual, expected, desc) {
    assert_true(Array.isArray(actual) || ArrayBuffer.isView(actual), (desc || "") + " actual is array-like");
    assert_equals(actual.length, expected.length, (desc || "") + " array length");
    for (let i = 0; i < expected.length; i++) {
      assert_equals(actual[i], expected[i], (desc || "") + " index " + i);
    }
  }

  function assert_greater_than(actual, expected, desc) {
    if (!(actual > expected)) {
      throw new AssertionError((desc ? desc + ": " : "") + actual + " <= " + expected);
    }
  }

  function assert_throws_dom(name, func, desc) {
    let threw = false;
    try {
      func();
    } catch (e) {
      threw = true;
      if (e && e.name !== name && String(e).indexOf(name) === -1) {
        throw new AssertionError((desc ? desc + ": " : "") + "expected DOMException " + name + ", got " + e);
      }
    }
    if (!threw) {
      throw new AssertionError((desc ? desc + ": " : "") + "expected DOMException " + name + " but did not throw");
    }
  }

  function assert_throws_js(constructor, func, desc) {
    let threw = false;
    try {
      func();
    } catch (e) {
      threw = true;
      if (!(e instanceof constructor)) {
        throw new AssertionError((desc ? desc + ": " : "") + "expected " + constructor.name + ", got " + e);
      }
    }
    if (!threw) {
      throw new AssertionError((desc ? desc + ": " : "") + "expected " + constructor.name + " but did not throw");
    }
  }

  function recordResult(name, passed, message) {
    tests.push({
      name: String(name || "unnamed test"),
      status: passed ? 0 : 1,
      status_name: passed ? "PASS" : "FAIL",
      message: message ? String(message) : null,
    });
  }

  function maybeFinish() {
    if (!setupDone || pendingAsync > 0 || completionFired) return;
    completionFired = true;
    const passed = tests.filter((t) => t.status === 0).length;
    const failed = tests.length - passed;
    const summary = {
      status: failed === 0 ? "PASS" : "FAIL",
      total: tests.length,
      passed,
      failed,
      tests: tests.slice(),
    };
    global.__wptResults = summary;
    document.title = "WPT_DONE:" + passed + "/" + tests.length + ":" + failed;
    let out = document.getElementById("log");
    if (!out && document.body) {
      out = document.createElement("pre");
      out.id = "log";
      document.body.appendChild(out);
    }
    if (out) {
      out.textContent = JSON.stringify(summary, null, 2);
    }
    for (const cb of completionCallbacks) {
      try {
        cb(tests, { status: failed === 0 ? 0 : 1 });
      } catch (_) {}
    }
  }

  function test(func, name) {
    try {
      func();
      recordResult(name, true, null);
    } catch (err) {
      recordResult(name, false, err && err.message ? err.message : String(err));
    }
    maybeFinish();
  }

  function async_test(funcOrName, maybeName) {
    const name = typeof funcOrName === "string" ? funcOrName : maybeName;
    const func = typeof funcOrName === "function" ? funcOrName : null;
    pendingAsync++;
    let doneCalled = false;
    const t = {
      step(fn) {
        if (doneCalled) return;
        try {
          fn();
        } catch (err) {
          doneCalled = true;
          pendingAsync--;
          recordResult(name, false, err && err.message ? err.message : String(err));
          maybeFinish();
        }
      },
      step_func(fn) {
        return function () {
          const args = arguments;
          t.step(() => fn.apply(this, args));
        };
      },
      step_func_done(fn) {
        return function () {
          const args = arguments;
          t.step(() => {
            if (fn) fn.apply(this, args);
            t.done();
          });
        };
      },
      done() {
        if (doneCalled) return;
        doneCalled = true;
        pendingAsync--;
        recordResult(name, true, null);
        maybeFinish();
      },
      unreached_func(msg) {
        return function () {
          t.step(() => {
            throw new AssertionError(msg || "unreached_func called");
          });
        };
      },
    };
    if (func) {
      t.step(() => func(t));
    }
    return t;
  }

  function promise_test(func, name) {
    pendingAsync++;
    Promise.resolve()
      .then(() => func())
      .then(
        () => {
          pendingAsync--;
          recordResult(name, true, null);
          maybeFinish();
        },
        (err) => {
          pendingAsync--;
          recordResult(name, false, err && err.message ? err.message : String(err));
          maybeFinish();
        }
      );
  }

  function add_completion_callback(cb) {
    if (typeof cb === "function") completionCallbacks.push(cb);
  }

  global.test = test;
  global.async_test = async_test;
  global.promise_test = promise_test;
  global.assert_true = assert_true;
  global.assert_false = assert_false;
  global.assert_equals = assert_equals;
  global.assert_not_equals = assert_not_equals;
  global.assert_array_equals = assert_array_equals;
  global.assert_greater_than = assert_greater_than;
  global.assert_throws_dom = assert_throws_dom;
  global.assert_throws_js = assert_throws_js;
  global.add_completion_callback = add_completion_callback;

  global.addEventListener("load", function () {
    setupDone = true;
    maybeFinish();
  });
})(window);

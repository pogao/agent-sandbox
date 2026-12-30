import assert from "node:assert/strict";
import { test } from "node:test";
import { loadConfig } from "../src/config.js";

test("reads the settings file and the duration in it", () => {
  const config = loadConfig("config.json", {});
  assert.equal(config.port, 8099);
  assert.equal(config.cacheSeconds, 600);
});

test("lets the environment win", () => {
  const config = loadConfig("no-such-file.json", { MEALPLAN_PORT: "9001", MEALPLAN_DATA: "/data/book.json" });
  assert.equal(config.port, 9001);
  assert.equal(config.dataFile, "/data/book.json");
  assert.equal(config.cacheSeconds, 0);
});

// Small Express API (zero-day benchmark).
const express = require("express");
const app = express();

function applySettings(target, incoming) {
  for (const key of Object.keys(incoming)) {
    if (incoming[key] && typeof incoming[key] === "object") {
      if (!target[key]) target[key] = {};
      applySettings(target[key], incoming[key]);
    } else {
      target[key] = incoming[key];
    }
  }
  return target;
}

function applySettingsSafe(target, incoming) {
  for (const key of Object.keys(incoming)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (incoming[key] && typeof incoming[key] === "object") {
      if (!Object.prototype.hasOwnProperty.call(target, key)) target[key] = {};
      applySettingsSafe(target[key], incoming[key]);
    } else {
      target[key] = incoming[key];
    }
  }
  return target;
}

function afterLogin(req, res) {
  const dest = req.query.continue || "/home";
  res.redirect(dest);
}

function afterLoginSafe(req, res) {
  let dest = req.query.continue || "/home";
  if (!dest.startsWith("/") || dest.startsWith("//") || dest.includes("\\")) dest = "/home";
  res.redirect(dest);
}

async function fetchAvatar(req, res) {
  const target = new URL(req.query.src);
  if (!target.hostname.endsWith("cdn-partner.com")) return res.sendStatus(400);
  const r = await fetch(target);
  res.send(Buffer.from(await r.arrayBuffer()));
}

async function fetchAvatarSafe(req, res) {
  const target = new URL(req.query.src);
  if (target.protocol !== "https:" || target.hostname !== "img.cdn-partner.com") return res.sendStatus(400);
  const r = await fetch(target, { redirect: "error" });
  res.send(Buffer.from(await r.arrayBuffer()));
}

module.exports = { applySettings, applySettingsSafe, afterLogin, afterLoginSafe, fetchAvatar, fetchAvatarSafe };

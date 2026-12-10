"use strict";

const path = require("path");
const contentScript = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(__dirname, "content.js");
const { analyze } = require(contentScript);

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  input += chunk;
});
process.stdin.on("end", () => {
  const samples = JSON.parse(input);
  if (!Array.isArray(samples)) throw new TypeError("Expected an array of email samples.");
  const results = samples.map((sample) => {
    const result = analyze(sample.email);
    return {
      sample_id: sample.sample_id,
      threat: result.threat,
      threat_score: result.threatScore,
      priority: result.priority,
      topic: result.topic,
      evidence_rules: result.threatEvidence
        .filter((evidence) => evidence.weight > 0)
        .map((evidence) => evidence.rule),
    };
  });
  process.stdout.write(JSON.stringify(results));
});

import { assessEmail } from "../src/guard.js";
import { cases } from "../fixtures/cases.js";

let tp = 0;
let fp = 0;
let fn = 0;
let tn = 0;
const rows = [];

for (const sample of cases) {
  const result = assessEmail(sample.message, sample.options ?? {});
  const predictedPositive = ["SUSPICIOUS", "HIGH"].includes(result.bucket);
  const actualPositive = sample.label === "spoof";
  if (predictedPositive && actualPositive) tp += 1;
  else if (predictedPositive && !actualPositive) fp += 1;
  else if (!predictedPositive && actualPositive) fn += 1;
  else tn += 1;

  rows.push({
    id: sample.id,
    label: sample.label,
    bucket: result.bucket,
    score: result.score,
    action: result.action,
    technique: result.domainMatch?.technique ?? "-"
  });
}

const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
const accuracy = (tp + tn) / cases.length;

console.log("| case | label | bucket | score | action | technique |");
console.log("| --- | --- | --- | --- | --- | --- |");
for (const row of rows) {
  console.log(`| ${row.id} | ${row.label} | ${row.bucket} | ${row.score} | ${row.action} | ${row.technique} |`);
}
console.log("");
console.log(`cases=${cases.length} tp=${tp} fp=${fp} fn=${fn} tn=${tn}`);
console.log(`precision=${precision.toFixed(3)} recall=${recall.toFixed(3)} f1=${f1.toFixed(3)} accuracy=${accuracy.toFixed(3)}`);

const failures = rows.filter((row) =>
  row.label === "legit"
    ? !["SAFE", "CAUTION"].includes(row.bucket)
    : !["SUSPICIOUS", "HIGH"].includes(row.bucket)
);
if (failures.length) {
  console.error(`failures: ${failures.map((row) => row.id).join(", ")}`);
  process.exitCode = 1;
}

const { initializeTestEnvironment, assertSucceeds, assertFails } = require("@firebase/rules-unit-testing");
const { readFileSync } = require("fs");
const { resolve } = require("path");

const PROJECT_ID = "demo-security-rules";

let testEnv;

before(async () => {
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules: readFileSync(resolve(__dirname, "../firestore.rules"), "utf8"),
      host: "127.0.0.1",
      port: 8080,
    },
  });
});

after(async () => {
  await testEnv.cleanup();
});

beforeEach(async () => {
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx
      .firestore()
      .doc("users/user-A/transactions/tx-001")
      .set({ amount: 250, description: "Invoice #1001" });
  });
});

afterEach(async () => {
  await testEnv.clearFirestore();
});

describe("users/{uid}/transactions — owner-read-only, never client-writable", () => {

  it("allows user A to read their own transaction", async () => {
    const db = testEnv.authenticatedContext("user-A").firestore();
    await assertSucceeds(db.doc("users/user-A/transactions/tx-001").get());
  });

  it("denies user B reading user A's transaction", async () => {
    const db = testEnv.authenticatedContext("user-B").firestore();
    await assertFails(db.doc("users/user-A/transactions/tx-001").get());
  });

  it("denies an unauthenticated read", async () => {
    const db = testEnv.unauthenticatedContext().firestore();
    await assertFails(db.doc("users/user-A/transactions/tx-001").get());
  });

  it("denies user A writing their own transaction", async () => {
    const db = testEnv.authenticatedContext("user-A").firestore();
    await assertFails(db.doc("users/user-A/transactions/tx-002").set({ amount: 999 }));
  });

  it("denies user B writing to user A's transaction path", async () => {
    const db = testEnv.authenticatedContext("user-B").firestore();
    await assertFails(db.doc("users/user-A/transactions/tx-003").set({ amount: 0 }));
  });

  it("allows user A to list their own transactions", async () => {
    const db = testEnv.authenticatedContext("user-A").firestore();
    await assertSucceeds(db.collection("users/user-A/transactions").get());
  });

  it("denies user B listing user A's transactions", async () => {
    const db = testEnv.authenticatedContext("user-B").firestore();
    await assertFails(db.collection("users/user-A/transactions").get());
  });

});
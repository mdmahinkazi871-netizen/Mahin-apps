const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_123";
const BOB_UID = "bob_456";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated users cannot read or write users, projects, or generationJobs", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const past = new Date(Date.now() - 2000);

  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(
    unauthDb.collection("users").doc(ALICE_UID).set({
      uid: ALICE_UID,
      fullName: "Unauthorized",
      email: "unauth@example.com",
      role: "producer",
      createdAt: past,
      updatedAt: past,
    })
  );
  await assertFails(unauthDb.collection("projects").where("userId", "==", ALICE_UID).get());
  await assertFails(unauthDb.collection("generationJobs").where("userId", "==", ALICE_UID).get());
  await assertFails(unauthDb.collection("admins").doc(ALICE_UID).get());
});

test("Users collection enforces owner access, omits passwords, and blocks self-assigned admin role", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const created = new Date(Date.now() - 10000);

  // Valid producer profile creation
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      uid: ALICE_UID,
      fullName: "Alice Producer",
      email: "alice@example.com",
      role: "producer",
      handle: "@alice.studio",
      bio: "Synthwave & AI vocal producer",
      preferredGenres: ["Synthwave", "Future Bass"],
      exportFormat: "WAV (24-bit)",
      sampleRate: "48 kHz",
      autoNormalize: true,
      highContrastWaveforms: true,
      reducedMotion: false,
      compactTrackView: false,
      createdAt: created,
      updatedAt: created,
    })
  );

  // Valid partial update
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      fullName: "Alice K.",
      bio: "Updated studio bio",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject self-escalation to admin on update
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      role: "admin",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject self-assigned admin on create
  await assertFails(
    testEnv.authenticatedContext(BOB_UID).firestore().collection("users").doc(BOB_UID).set({
      uid: BOB_UID,
      fullName: "Bob Escalator",
      email: "bob@example.com",
      role: "admin",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Reject storing password or ghost fields
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      password: "plaintext_password",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject immutable createdAt modification
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      createdAt: new Date(Date.now() - 500),
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

test("Projects collection enforces userId query filter, Storage path ownership, and cross-user isolation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const created = new Date(Date.now() - 10000);

  // Valid project create matching Kotlin payload (no @DocumentId `id` field)
  await assertSucceeds(
    aliceDb.collection("projects").doc("proj_1").set({
      projectId: "proj_1",
      userId: ALICE_UID,
      projectName: "Midnight Voltage",
      originalVocalPath: `vocals/${ALICE_UID}/proj_1_vocal.wav`,
      instrumentalPath: "",
      finalAudioPath: "",
      status: "vocal_uploaded",
      duration: 198000,
      genre: "Electric Synthwave",
      bpm: 124,
      musicalKey: "F# Minor",
      stageCompleted: 2,
      mastered: false,
      createdAt: created,
      updatedAt: created,
    })
  );

  // Filtered owner query succeeds; unfiltered list fails
  await assertSucceeds(
    aliceDb.collection("projects").where("userId", "==", ALICE_UID).get()
  );
  await assertFails(aliceDb.collection("projects").get());

  // Cross-user read, update, and delete fail
  await assertFails(bobDb.collection("projects").doc("proj_1").get());
  await assertFails(
    bobDb.collection("projects").doc("proj_1").update({
      projectName: "Hijacked",
      updatedAt: new Date(Date.now() - 1000),
    })
  );
  await assertFails(bobDb.collection("projects").doc("proj_1").delete());

  // Reject Storage path pointing to another user's folder
  await assertFails(
    aliceDb.collection("projects").doc("proj_spoof_path").set({
      projectId: "proj_spoof_path",
      userId: ALICE_UID,
      projectName: "Spoof Path",
      originalVocalPath: `vocals/${BOB_UID}/stolen.wav`,
      instrumentalPath: "",
      finalAudioPath: "",
      status: "vocal_uploaded",
      duration: 120000,
      createdAt: created,
      updatedAt: created,
    })
  );

  // Reject client forging backend-generated finalAudioPath on create or update
  await assertFails(
    aliceDb.collection("projects").doc("proj_1").update({
      finalAudioPath: `final-audio/${ALICE_UID}/forged.wav`,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject @DocumentId `id` field
  await assertFails(
    aliceDb.collection("projects").doc("proj_with_id").set({
      id: "proj_with_id",
      projectId: "proj_with_id",
      userId: ALICE_UID,
      projectName: "Extra ID",
      originalVocalPath: "",
      instrumentalPath: "",
      finalAudioPath: "",
      status: "draft",
      duration: 120000,
      createdAt: created,
      updatedAt: created,
    })
  );

  // Valid owner partial update
  await assertSucceeds(
    aliceDb.collection("projects").doc("proj_1").update({
      projectName: "Midnight Voltage v2",
      updatedAt: new Date(Date.now() - 1000),
    })
  );
});

test("GenerationJobs collection verifies parent project ownership, enforces queued creation, and blocks cross-user access", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const created = new Date(Date.now() - 10000);

  await assertSucceeds(
    aliceDb.collection("projects").doc("proj_alice").set({
      projectId: "proj_alice",
      userId: ALICE_UID,
      projectName: "Neon Pulse",
      originalVocalPath: `vocals/${ALICE_UID}/take1.wav`,
      instrumentalPath: "",
      finalAudioPath: "",
      status: "vocal_uploaded",
      duration: 150000,
      createdAt: created,
      updatedAt: created,
    })
  );

  // Enqueue job for Alice's owned project with generationMode succeeds
  await assertSucceeds(
    aliceDb.collection("generationJobs").doc("job_1").set({
      jobId: "job_1",
      userId: ALICE_UID,
      projectId: "proj_alice",
      status: "queued",
      progress: 0,
      currentStage: "Analyzing Vocal",
      generationMode: "automatic",
      createdAt: created,
    })
  );

  // Enqueue job with forged instrumentalPath fails
  await assertFails(
    aliceDb.collection("generationJobs").doc("job_forged_inst").set({
      jobId: "job_forged_inst",
      userId: ALICE_UID,
      projectId: "proj_alice",
      status: "queued",
      progress: 0,
      currentStage: "Analyzing Vocal",
      instrumentalPath: `instrumentals/${ALICE_UID}/fake.wav`,
      createdAt: created,
    })
  );

  // Owner filtered list query succeeds; unfiltered query fails
  await assertSucceeds(
    aliceDb.collection("generationJobs").where("userId", "==", ALICE_UID).get()
  );
  await assertFails(aliceDb.collection("generationJobs").get());

  // Bob cannot create a generationJob referencing Alice's project
  await assertFails(
    bobDb.collection("generationJobs").doc("job_bob_hijack").set({
      jobId: "job_bob_hijack",
      userId: BOB_UID,
      projectId: "proj_alice",
      status: "queued",
      progress: 0,
      currentStage: "Analyzing Vocal",
      createdAt: created,
    })
  );

  // Alice cannot forge a job with status 'completed' or for a non-existent project
  await assertFails(
    aliceDb.collection("generationJobs").doc("job_forged").set({
      jobId: "job_forged",
      userId: ALICE_UID,
      projectId: "proj_alice",
      status: "completed",
      progress: 100,
      currentStage: "Preparing Final Mix",
      createdAt: created,
    })
  );
  await assertFails(
    aliceDb.collection("generationJobs").doc("job_orphan").set({
      jobId: "job_orphan",
      userId: ALICE_UID,
      projectId: "missing_project",
      status: "queued",
      progress: 0,
      currentStage: "Analyzing Vocal",
      createdAt: created,
    })
  );

  // Owner can cancel a queued job
  await assertSucceeds(
    aliceDb.collection("generationJobs").doc("job_1").update({
      status: "cancelled",
      completedAt: new Date(Date.now() - 1000),
    })
  );

  // Terminal state lock: once cancelled, owner cannot re-open or alter job
  await assertFails(
    aliceDb.collection("generationJobs").doc("job_1").update({
      status: "queued",
    })
  );
});

test("AnalysisJobs collection enforces owner-only lifecycle and prevents forging completed analysis results", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const created = new Date(Date.now() - 10000);

  await assertSucceeds(
    aliceDb.collection("projects").doc("proj_ana").set({
      projectId: "proj_ana",
      userId: ALICE_UID,
      projectName: "Analysis Vocal",
      originalVocalPath: "",
      instrumentalPath: "",
      finalAudioPath: "",
      status: "draft",
      duration: 90000,
      sampleRateHz: 48000,
      channels: 1,
      analysisStatus: "pending",
      analysisProgress: 0,
      createdAt: created,
      updatedAt: created,
    })
  );

  await assertSucceeds(
    aliceDb.collection("analysisJobs").doc("ajob_1").set({
      jobId: "ajob_1",
      userId: ALICE_UID,
      projectId: "proj_ana",
      vocalStoragePath: "",
      status: "uploading",
      progress: 35,
      statusMessage: "Uploading vocal audio...",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Filtered query succeeds; unfiltered and cross-user fail
  await assertSucceeds(
    aliceDb.collection("analysisJobs").where("userId", "==", ALICE_UID).get()
  );
  await assertFails(aliceDb.collection("analysisJobs").get());
  await assertFails(bobDb.collection("analysisJobs").doc("ajob_1").get());

  // Owner can transition to analyzing with owned vocal path
  await assertSucceeds(
    aliceDb.collection("analysisJobs").doc("ajob_1").update({
      vocalStoragePath: `vocals/${ALICE_UID}/take.wav`,
      status: "analyzing",
      progress: 80,
      statusMessage: "Analyzing audio with FFmpeg & librosa...",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Client cannot forge 'completed' status on analysisJobs or projects
  await assertFails(
    aliceDb.collection("analysisJobs").doc("ajob_1").update({
      status: "completed",
      progress: 100,
      statusMessage: "Forged",
      updatedAt: new Date(Date.now() - 500),
    })
  );
  await assertFails(
    aliceDb.collection("projects").doc("proj_ana").update({
      analysisStatus: "completed",
      estimatedBpm: 128,
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

test("Admins collection blocks client writes and cross-user reads", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  await assertSucceeds(aliceDb.collection("admins").doc(ALICE_UID).get());
  await assertFails(aliceDb.collection("admins").doc(BOB_UID).get());
  await assertFails(aliceDb.collection("admins").get());
  await assertFails(
    aliceDb.collection("admins").doc(ALICE_UID).set({ role: "admin" })
  );
});

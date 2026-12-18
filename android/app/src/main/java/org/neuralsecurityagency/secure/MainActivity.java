package org.neuralsecurityagency.secure;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int PICK_FILE_REQUEST = 1001;

    private TextView versionText;
    private TextView resultText;
    private RadioGroup scanModeGroup;
    private Button runScanBtn;
    private Button pickFileBtn;
    private Button selfTestBtn;

    private LinearLayout remediationBar;
    private Button deleteThreatBtn;
    private Button blockThreatBtn;
    private Button cancelThreatBtn;

    private final List<String> pendingThreatPaths = new ArrayList<>();
    private Uri pendingDocumentUri = null;
    private String pendingDocumentName = null;

    private static final int MODE_QUICK = NativeScanner.LEVEL_QUICK;
    private static final int MODE_DEEP = NativeScanner.LEVEL_DEEP;
    private static final int MODE_CUSTOM = NativeScanner.LEVEL_CUSTOM;
    private static final int MODE_ALL_DEVICE = NativeScanner.LEVEL_ALL_DEVICE;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        int pad = dp(20);
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.parseColor("#F8FAFC"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, dp(28), pad, dp(32));
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView orgLabel = new TextView(this);
        orgLabel.setText("NEURAL SECURITY AGENCY");
        orgLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        orgLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        orgLabel.setTextColor(Color.parseColor("#1D4ED8"));
        root.addView(orgLabel);

        TextView title = new TextView(this);
        title.setText("Secure — Device Protection");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.parseColor("#0F172A"));
        title.setPadding(0, dp(4), 0, dp(6));
        root.addView(title);

        versionText = new TextView(this);
        versionText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        versionText.setTypeface(Typeface.MONOSPACE);
        versionText.setTextColor(Color.parseColor("#475569"));
        versionText.setPadding(0, 0, 0, dp(16));
        root.addView(versionText);

        try {
            versionText.setText(NativeScanner.nativeEngineVersion());
        } catch (Throwable t) {
            versionText.setText("Scanner initialization error: " + t.getMessage());
        }

        TextView modeLabel = new TextView(this);
        modeLabel.setText("Choose Protection Mode");
        modeLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        modeLabel.setTypeface(Typeface.DEFAULT_BOLD);
        modeLabel.setTextColor(Color.parseColor("#0F172A"));
        modeLabel.setPadding(0, dp(4), 0, dp(6));
        root.addView(modeLabel);

        scanModeGroup = new RadioGroup(this);
        scanModeGroup.setOrientation(RadioGroup.VERTICAL);

        RadioButton rbAll = new RadioButton(this);
        rbAll.setId(MODE_ALL_DEVICE);
        rbAll.setText("All-Device Scan (Full storage, downloads & installed staging)");

        RadioButton rbQuick = new RadioButton(this);
        rbQuick.setId(MODE_QUICK);
        rbQuick.setText("Quick Scan (Downloads & recent files)");

        RadioButton rbDeep = new RadioButton(this);
        rbDeep.setId(MODE_DEEP);
        rbDeep.setText("Deep Scan (Thorough archive & binary inspection)");

        RadioButton rbCustom = new RadioButton(this);
        rbCustom.setId(MODE_CUSTOM);
        rbCustom.setText("Custom File Scan (Select any file)");

        scanModeGroup.addView(rbAll);
        scanModeGroup.addView(rbQuick);
        scanModeGroup.addView(rbDeep);
        scanModeGroup.addView(rbCustom);
        scanModeGroup.check(MODE_ALL_DEVICE);
        root.addView(scanModeGroup);

        LinearLayout.LayoutParams btnParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        btnParams.topMargin = dp(14);

        runScanBtn = new Button(this);
        runScanBtn.setText("Start Selected Scan");
        runScanBtn.setTextColor(Color.WHITE);
        runScanBtn.setBackgroundColor(Color.parseColor("#1D4ED8"));
        runScanBtn.setPadding(dp(16), dp(14), dp(16), dp(14));
        runScanBtn.setOnClickListener(v -> triggerSelectedScan());
        root.addView(runScanBtn, btnParams);

        LinearLayout.LayoutParams fileBtnParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        fileBtnParams.topMargin = dp(10);

        pickFileBtn = new Button(this);
        pickFileBtn.setText("Inspect Specific File or ZIP Archive");
        pickFileBtn.setTextColor(Color.parseColor("#0F172A"));
        pickFileBtn.setBackgroundColor(Color.parseColor("#E2E8F0"));
        pickFileBtn.setPadding(dp(16), dp(12), dp(16), dp(12));
        pickFileBtn.setOnClickListener(v -> launchFilePicker());
        root.addView(pickFileBtn, fileBtnParams);

        LinearLayout.LayoutParams secBtnParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        secBtnParams.topMargin = dp(10);

        selfTestBtn = new Button(this);
        selfTestBtn.setText("Verify Built-in Security Integrity (7 Checks)");
        selfTestBtn.setTextColor(Color.parseColor("#0F172A"));
        selfTestBtn.setBackgroundColor(Color.parseColor("#F1F5F9"));
        selfTestBtn.setPadding(dp(16), dp(12), dp(16), dp(12));
        selfTestBtn.setOnClickListener(v -> runSelfTests());
        root.addView(selfTestBtn, secBtnParams);

        /* Strictly 3 Threat Remediation Options (Delete / Block / Cancel) */
        remediationBar = new LinearLayout(this);
        remediationBar.setOrientation(LinearLayout.HORIZONTAL);
        remediationBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams remParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        remParams.topMargin = dp(14);

        LinearLayout.LayoutParams actionCol = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);
        actionCol.rightMargin = dp(6);

        deleteThreatBtn = new Button(this);
        deleteThreatBtn.setText("Delete");
        deleteThreatBtn.setTextColor(Color.WHITE);
        deleteThreatBtn.setBackgroundColor(Color.parseColor("#B91C1C"));
        deleteThreatBtn.setOnClickListener(v -> handleDeleteThreat());
        remediationBar.addView(deleteThreatBtn, actionCol);

        LinearLayout.LayoutParams blockCol = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);
        blockCol.rightMargin = dp(6);

        blockThreatBtn = new Button(this);
        blockThreatBtn.setText("Block");
        blockThreatBtn.setTextColor(Color.WHITE);
        blockThreatBtn.setBackgroundColor(Color.parseColor("#0F172A"));
        blockThreatBtn.setOnClickListener(v -> handleBlockThreat());
        remediationBar.addView(blockThreatBtn, blockCol);

        LinearLayout.LayoutParams cancelCol = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);

        cancelThreatBtn = new Button(this);
        cancelThreatBtn.setText("Cancel");
        cancelThreatBtn.setTextColor(Color.parseColor("#0F172A"));
        cancelThreatBtn.setBackgroundColor(Color.parseColor("#CBD5E1"));
        cancelThreatBtn.setOnClickListener(v -> handleCancelRemediation());
        remediationBar.addView(cancelThreatBtn, cancelCol);

        root.addView(remediationBar, remParams);

        resultText = new TextView(this);
        resultText.setText("Ready. Choose All-Device Scan, Quick Scan, Deep Scan, or pick any file to inspect offline.");
        resultText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        resultText.setTypeface(Typeface.MONOSPACE);
        resultText.setTextColor(Color.parseColor("#0F172A"));
        resultText.setBackgroundColor(Color.WHITE);
        resultText.setPadding(dp(16), dp(16), dp(16), dp(16));
        LinearLayout.LayoutParams resParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        resParams.topMargin = dp(18);
        root.addView(resultText, resParams);

        setContentView(scroll);
    }

    private void clearPendingThreats() {
        pendingThreatPaths.clear();
        pendingDocumentUri = null;
        pendingDocumentName = null;
        remediationBar.setVisibility(View.GONE);
    }

    private void triggerSelectedScan() {
        int mode = scanModeGroup.getCheckedRadioButtonId();
        if (mode == MODE_CUSTOM) {
            launchFilePicker();
            return;
        }
        runDirectoryScan(mode);
    }

    private void runDirectoryScan(int levelMode) {
        clearPendingThreats();
        setActionsEnabled(false);
        final String modeTitle = levelMode == MODE_ALL_DEVICE
                ? "All-Device Scan"
                : (levelMode == MODE_QUICK ? "Quick Scan" : "Deep Scan");
        resultText.setText("Running " + modeTitle + " offline across accessible device directories...");

        new Thread(() -> {
            try {
                List<File> targets = new ArrayList<>();
                if (levelMode == MODE_QUICK) {
                    File dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                    if (dl != null && dl.exists()) targets.add(dl);
                    targets.add(getFilesDir());
                } else {
                    File ext = Environment.getExternalStorageDirectory();
                    if (ext != null && ext.exists()) targets.add(ext);
                    targets.add(getFilesDir());
                    targets.add(getCacheDir());
                }

                int totalScanned = 0;
                int totalFlagged = 0;
                int totalClean = 0;
                final List<String> foundPaths = new ArrayList<>();
                StringBuilder report = new StringBuilder();
                int speed = (levelMode == MODE_QUICK) ? NativeScanner.SPEED_FAST : NativeScanner.SPEED_DEEP;

                for (File dir : targets) {
                    if (dir == null || !dir.exists() || !dir.canRead()) continue;
                    String rawJson = NativeScanner.nativeScanDirectory(dir.getAbsolutePath(), levelMode, speed);
                    JSONObject obj = new JSONObject(rawJson);
                    if (!obj.has("error")) {
                        totalScanned += obj.optInt("filesScanned", 0);
                        totalFlagged += obj.optInt("threatsFound", 0);
                        totalClean += obj.optInt("cleanFiles", 0);
                        JSONArray arr = obj.optJSONArray("threatPaths");
                        if (arr != null) {
                            for (int i = 0; i < arr.length(); i++) {
                                String tp = arr.optString(i, "");
                                if (!tp.isEmpty()) foundPaths.add(tp);
                            }
                        }
                        report.append("- ").append(dir.getAbsolutePath())
                              .append(": ").append(obj.optInt("filesScanned", 0))
                              .append(" scanned, ").append(obj.optInt("threatsFound", 0))
                              .append(" flagged\n");
                    }
                }

                final int flaggedFinal = totalFlagged;
                final String summary = "Mode: " + modeTitle + "\n"
                        + "Files Scanned: " + totalScanned + "\n"
                        + "Clean Files: " + totalClean + "\n"
                        + "Flagged Items: " + totalFlagged + "\n"
                        + "Status: " + (totalFlagged == 0
                            ? "DEVICE CLEAN"
                            : "THREATS DETECTED — CHOOSE DELETE, BLOCK, OR CANCEL")
                        + "\n\nLocations Covered:\n"
                        + (report.length() > 0 ? report.toString() : "- App sandbox storage scanned\n");

                runOnUiThread(() -> {
                    resultText.setText(summary);
                    if (flaggedFinal > 0 && !foundPaths.isEmpty()) {
                        pendingThreatPaths.addAll(foundPaths);
                        remediationBar.setVisibility(View.VISIBLE);
                    }
                    setActionsEnabled(true);
                });
            } catch (Throwable t) {
                final String err = modeTitle + " failed: " + t.getMessage();
                runOnUiThread(() -> {
                    resultText.setText(err);
                    setActionsEnabled(true);
                });
            }
        }).start();
    }

    private void runSelfTests() {
        clearPendingThreats();
        setActionsEnabled(false);
        resultText.setText("Verifying integrity hashes, archive unpacking, and threat signatures...");
        new Thread(() -> {
            int ok;
            try {
                ok = NativeScanner.nativeSelfTest();
            } catch (Throwable t) {
                final String msg = "Self-check error: " + t.getMessage();
                runOnUiThread(() -> {
                    resultText.setText(msg);
                    setActionsEnabled(true);
                });
                return;
            }
            final int rc = ok;
            runOnUiThread(() -> {
                resultText.setText(rc != 0
                        ? "Security Integrity Check: PASS (All 7 Suites Verified)"
                        : "Security Integrity Check: FAILED");
                setActionsEnabled(true);
            });
        }).start();
    }

    private void launchFilePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, PICK_FILE_REQUEST);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == PICK_FILE_REQUEST && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            if (uri != null) {
                inspectDocumentUri(uri);
            }
        }
    }

    private void inspectDocumentUri(Uri uri) {
        clearPendingThreats();
        setActionsEnabled(false);
        final int checked = scanModeGroup.getCheckedRadioButtonId();
        final int speed = (checked == MODE_QUICK) ? NativeScanner.SPEED_FAST : NativeScanner.SPEED_DEEP;
        final String displayName = queryDisplayName(uri);
        resultText.setText("Inspecting " + displayName + " locally on device...");

        new Thread(() -> {
            File tmp = null;
            boolean keepForRemediation = false;
            try {
                String safeName = displayName.replaceAll("[^A-Za-z0-9._-]", "_");
                if (safeName.isEmpty()) safeName = "sample.bin";
                tmp = new File(getCacheDir(), safeName);
                try (InputStream in = getContentResolver().openInputStream(uri);
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) {
                        throw new IllegalStateException("Cannot open selected file");
                    }
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                    }
                }

                String rawJson = NativeScanner.nativeInspectFile(tmp.getAbsolutePath(), speed);
                JSONObject obj = new JSONObject(rawJson);
                final String formatted;
                boolean flagged = false;
                if (obj.has("error")) {
                    formatted = "Inspection Error: " + obj.getString("error");
                } else {
                    String verdict = obj.getString("verdict");
                    flagged = !"CLEAN".equals(verdict);
                    keepForRemediation = flagged;
                    formatted = "File: " + displayName + "\n"
                            + "Verdict: " + verdict + "\n"
                            + "Architecture: " + obj.optString("arch", "Standard") + "\n"
                            + "Overall Risk: " + obj.getDouble("aggregatedRisk") + "%\n"
                            + "Heuristic Score: " + obj.getDouble("deterministicScore") + "%\n"
                            + "Classifier Score: " + obj.getDouble("mlScore") + "%\n"
                            + "Entropy: " + obj.getDouble("entropy") + " / 8.0\n"
                            + "Full SHA-256: " + obj.getBoolean("hasFullSha256") + "\n"
                            + "Digest: " + obj.getString("sha256")
                            + (flagged ? "\n\nAction Required: Choose Delete, Block, or Cancel." : "");
                }

                final File stagedFile = tmp;
                final boolean showActions = flagged;
                runOnUiThread(() -> {
                    resultText.setText(formatted);
                    if (showActions) {
                        pendingThreatPaths.add(stagedFile.getAbsolutePath());
                        pendingDocumentUri = uri;
                        pendingDocumentName = displayName;
                        remediationBar.setVisibility(View.VISIBLE);
                    }
                    setActionsEnabled(true);
                });
            } catch (Throwable t) {
                final String err = "Inspection failed: " + t.getMessage();
                runOnUiThread(() -> {
                    resultText.setText(err);
                    setActionsEnabled(true);
                });
            } finally {
                if (!keepForRemediation && tmp != null && tmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
            }
        }).start();
    }

    private void handleDeleteThreat() {
        final List<String> paths = new ArrayList<>(pendingThreatPaths);
        final Uri docUri = pendingDocumentUri;
        final String docName = pendingDocumentName;
        setActionsEnabled(false);

        new Thread(() -> {
            int deleted = 0;
            for (String p : paths) {
                if (NativeScanner.nativeDeleteThreat(p) != 0) {
                    deleted++;
                }
            }
            if (docUri != null) {
                try {
                    if (DocumentsContract.deleteDocument(getContentResolver(), docUri)) {
                        deleted = Math.max(deleted, 1);
                    }
                } catch (Throwable ignored) {
                }
            }
            final int totalDeleted = deleted;
            final String label = (docName != null) ? docName : (paths.size() + " item(s)");
            runOnUiThread(() -> {
                clearPendingThreats();
                resultText.setText("DELETED: Removed " + label + " (" + totalDeleted + " removed).");
                setActionsEnabled(true);
            });
        }).start();
    }

    private void handleBlockThreat() {
        final List<String> paths = new ArrayList<>(pendingThreatPaths);
        final String docName = pendingDocumentName;
        final String vaultDir = new File(getFilesDir(), ".nsa_quarantine").getAbsolutePath();
        setActionsEnabled(false);

        new Thread(() -> {
            int blocked = 0;
            for (String p : paths) {
                if (NativeScanner.nativeBlockThreat(p, vaultDir) != 0) {
                    blocked++;
                }
            }
            final int totalBlocked = blocked;
            final String label = (docName != null) ? docName : (paths.size() + " item(s)");
            runOnUiThread(() -> {
                clearPendingThreats();
                resultText.setText("BLOCKED: Isolated & neutralized " + label
                        + " into private quarantine vault (" + totalBlocked + " blocked).");
                setActionsEnabled(true);
            });
        }).start();
    }

    private void handleCancelRemediation() {
        for (String p : pendingThreatPaths) {
            if (p.startsWith(getCacheDir().getAbsolutePath())) {
                //noinspection ResultOfMethodCallIgnored
                new File(p).delete();
            }
        }
        clearPendingThreats();
        resultText.setText("CANCELLED: All original files kept untouched.");
    }

    private void setActionsEnabled(boolean enabled) {
        runScanBtn.setEnabled(enabled);
        pickFileBtn.setEnabled(enabled);
        selfTestBtn.setEnabled(enabled);
        deleteThreatBtn.setEnabled(enabled);
        blockThreatBtn.setEnabled(enabled);
        cancelThreatBtn.setEnabled(enabled);
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String val = cursor.getString(idx);
                    if (val != null && !val.isEmpty()) return val;
                }
            }
        } catch (Throwable ignored) {
        }
        String last = uri.getLastPathSegment();
        return (last != null && !last.isEmpty()) ? last : "selected_file";
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }
}

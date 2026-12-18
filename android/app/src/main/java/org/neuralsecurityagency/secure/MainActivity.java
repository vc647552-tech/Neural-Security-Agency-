package org.neuralsecurityagency.secure;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.util.TypedValue;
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
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int PICK_FILE_REQUEST = 1001;

    private TextView versionText;
    private TextView resultText;
    private RadioGroup speedGroup;
    private Button selfTestBtn;
    private Button pickFileBtn;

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
        title.setText("Secure — Offline C17 Scanner");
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
            versionText.setText("Native JNI load error: " + t.getMessage());
        }

        TextView speedLabel = new TextView(this);
        speedLabel.setText("Scan Depth");
        speedLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        speedLabel.setTypeface(Typeface.DEFAULT_BOLD);
        speedLabel.setTextColor(Color.parseColor("#0F172A"));
        speedLabel.setPadding(0, dp(4), 0, dp(6));
        root.addView(speedLabel);

        speedGroup = new RadioGroup(this);
        speedGroup.setOrientation(RadioGroup.HORIZONTAL);
        RadioButton rbFast = new RadioButton(this);
        rbFast.setId(NativeScanner.SPEED_FAST);
        rbFast.setText("Quick");
        RadioButton rbBal = new RadioButton(this);
        rbBal.setId(NativeScanner.SPEED_BALANCED);
        rbBal.setText("Balanced");
        RadioButton rbDeep = new RadioButton(this);
        rbDeep.setId(NativeScanner.SPEED_DEEP);
        rbDeep.setText("Deep");
        speedGroup.addView(rbFast);
        speedGroup.addView(rbBal);
        speedGroup.addView(rbDeep);
        speedGroup.check(NativeScanner.SPEED_DEEP);
        root.addView(speedGroup);

        LinearLayout.LayoutParams btnParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        btnParams.topMargin = dp(14);

        pickFileBtn = new Button(this);
        pickFileBtn.setText("Select File to Inspect");
        pickFileBtn.setTextColor(Color.WHITE);
        pickFileBtn.setBackgroundColor(Color.parseColor("#1D4ED8"));
        pickFileBtn.setPadding(dp(16), dp(14), dp(16), dp(14));
        pickFileBtn.setOnClickListener(v -> launchFilePicker());
        root.addView(pickFileBtn, btnParams);

        LinearLayout.LayoutParams secBtnParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        secBtnParams.topMargin = dp(10);

        selfTestBtn = new Button(this);
        selfTestBtn.setText("Run C17 Engine Self-Test (6 QA Suites)");
        selfTestBtn.setTextColor(Color.parseColor("#0F172A"));
        selfTestBtn.setBackgroundColor(Color.parseColor("#E2E8F0"));
        selfTestBtn.setPadding(dp(16), dp(12), dp(16), dp(12));
        selfTestBtn.setOnClickListener(v -> runSelfTests());
        root.addView(selfTestBtn, secBtnParams);

        resultText = new TextView(this);
        resultText.setText("Ready. Select any file on your device or run the built-in QA suite.");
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

    private void runSelfTests() {
        selfTestBtn.setEnabled(false);
        resultText.setText("Running C17 NIST SHA-256, TOCTOU, and Tiny-MLP tests...");
        new Thread(() -> {
            int ok;
            try {
                ok = NativeScanner.nativeSelfTest();
            } catch (Throwable t) {
                final String msg = "Self-test error: " + t.getMessage();
                runOnUiThread(() -> {
                    resultText.setText(msg);
                    selfTestBtn.setEnabled(true);
                });
                return;
            }
            final int rc = ok;
            runOnUiThread(() -> {
                resultText.setText(rc != 0
                        ? "Self-Test Result: PASS (6 / 6 C17 QA Suites Verified)"
                        : "Self-Test Result: FAILED");
                selfTestBtn.setEnabled(true);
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
        pickFileBtn.setEnabled(false);
        final int checked = speedGroup.getCheckedRadioButtonId();
        final int speed = (checked >= 0) ? checked : NativeScanner.SPEED_DEEP;
        final String displayName = queryDisplayName(uri);
        resultText.setText("Inspecting " + displayName + " offline via C17 engine...");

        new Thread(() -> {
            File tmp = null;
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
                if (obj.has("error")) {
                    formatted = "Inspection Error: " + obj.getString("error");
                } else {
                    formatted = "File: " + displayName + "\n"
                            + "Verdict: " + obj.getString("verdict") + "\n"
                            + "Aggregated Risk: " + obj.getDouble("aggregatedRisk") + "%\n"
                            + "Rules Score: " + obj.getDouble("deterministicScore") + "%\n"
                            + "Tiny-MLP Score: " + obj.getDouble("mlScore") + "%\n"
                            + "Shannon Entropy: " + obj.getDouble("entropy") + " / 8.0\n"
                            + "Full SHA-256: " + obj.getBoolean("hasFullSha256") + "\n"
                            + "Digest: " + obj.getString("sha256");
                }
                runOnUiThread(() -> {
                    resultText.setText(formatted);
                    pickFileBtn.setEnabled(true);
                });
            } catch (Throwable t) {
                final String err = "Inspection failed: " + t.getMessage();
                runOnUiThread(() -> {
                    resultText.setText(err);
                    pickFileBtn.setEnabled(true);
                });
            } finally {
                if (tmp != null && tmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
            }
        }).start();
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

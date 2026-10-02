package com.pentathon.trustedzone;

import android.app.Activity;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Bundle;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class MainActivity extends Activity {

    private static final byte[] KEY_PART_A = {
            -112, -52, 29, 73, -69, -7, -84, 7, -20, -1, -123, -48, -115, -90, -57, -75
    };
    private static final byte[] KEY_PART_B = {
            24, 99, 116, 32, 48, -63, 16, 99, 47, -8, -29, -64, 105, -113, -28, -34
    };
    private static final byte[] RUNTIME_IV = {
            -111, 30, 63, -79, -78, 6, -82, 56, 87, 29, 10, 23, 18, 64, 99, -77
    };
    private static final String EXPECTED_CERT_SHA256 =
            "80ba37d87e60be76b2b8106a81cb34628bddc4372916a947b8786cd940de88a7";

    private TextView statusView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        int pad = dpToPx(16);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad, pad, pad);

        statusView = new TextView(this);
        statusView.setText("Checking device...");
        layout.addView(statusView);

        ScrollView scrollView = new ScrollView(this);
        scrollView.addView(layout);
        setContentView(scrollView);

        runChecksAndUnlock();
    }

    private int dpToPx(int dp) {
        float density = getResources().getDisplayMetrics().density;
        return Math.round(dp * density);
    }

    private void runChecksAndUnlock() {
        boolean tracerOk = checkTracerPid();
        boolean mapsOk = checkMaps();
        boolean certOk = checkSignature();

        if (!tracerOk || !mapsOk || !certOk) {
            statusView.setText("Device not trusted.");
            return;
        }

        try {
            byte[] key = reconstructKey();
            byte[] recordA = readAsset("record_a.enc");
            byte[] recordB = readAsset("record_b.enc");

            byte[] plainA = aesDecrypt(key, recordA);
            byte[] plainB = aesDecrypt(key, recordB);

            writeExternal("record_a.dec", plainA);
            writeExternal("record_b.dec", plainB);

            StringBuilder sb = new StringBuilder();
            sb.append("Device trusted.\n\n");
            sb.append("record_a:\n").append(new String(plainA, "UTF-8")).append("\n\n");
            sb.append("record_b:\n").append(new String(plainB, "UTF-8")).append("\n\n");
            sb.append("Saved to app-external files dir.");
            statusView.setText(sb.toString());
        } catch (Exception e) {
            statusView.setText("Unlock failed.");
        }
    }

    private boolean checkTracerPid() {
        try {
            BufferedReader reader = new BufferedReader(new FileReader("/proc/self/status"));
            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.startsWith("TracerPid:")) {
                        String value = line.substring("TracerPid:".length()).trim();
                        return "0".equals(value);
                    }
                }
            } finally {
                reader.close();
            }
        } catch (Exception e) {
            return false;
        }
        return false;
    }

    private boolean checkMaps() {
        String[] suspicious = { "frida", "xposed", "substrate", "gadget" };
        try {
            BufferedReader reader = new BufferedReader(new FileReader("/proc/self/maps"));
            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    String lower = line.toLowerCase(Locale.US);
                    for (String needle : suspicious) {
                        if (lower.contains(needle)) {
                            return false;
                        }
                    }
                }
            } finally {
                reader.close();
            }
        } catch (Exception e) {
            return false;
        }
        return true;
    }

    private boolean checkSignature() {
        try {
            byte[] certBytes;
            PackageManager pm = getPackageManager();
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo info = pm.getPackageInfo(getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
                SigningInfo signingInfo = info.signingInfo;
                Signature[] signatures = signingInfo.getApkContentsSigners();
                certBytes = signatures[0].toByteArray();
            } else {
                PackageInfo info = pm.getPackageInfo(getPackageName(), PackageManager.GET_SIGNATURES);
                certBytes = info.signatures[0].toByteArray();
            }
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(certBytes);
            return EXPECTED_CERT_SHA256.equals(bytesToHex(hash));
        } catch (Exception e) {
            return false;
        }
    }

    private byte[] reconstructKey() {
        byte[] key = new byte[KEY_PART_A.length];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) (KEY_PART_A[i] ^ KEY_PART_B[i]);
        }
        return key;
    }

    private byte[] readAsset(String name) throws Exception {
        InputStream is = getAssets().open(name);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int read;
        while ((read = is.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        is.close();
        return buffer.toByteArray();
    }

    private byte[] aesDecrypt(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(RUNTIME_IV));
        return cipher.doFinal(data);
    }

    private void writeExternal(String name, byte[] data) throws Exception {
        File dir = getExternalFilesDir(null);
        if (dir == null) {
            return;
        }
        File out = new File(dir, name);
        FileOutputStream fos = new FileOutputStream(out);
        fos.write(data);
        fos.close();
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b));
        }
        return sb.toString();
    }
}

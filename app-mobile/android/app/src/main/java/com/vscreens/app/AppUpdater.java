package com.vscreens.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.widget.Toast;
import androidx.core.content.FileProvider;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.concurrent.Executors;
import org.json.JSONObject;

public final class AppUpdater {
    private static final String VERSION_ENDPOINT = "https://vscreens-api.inverpave.com/app/version?platform=";
    private static boolean checkedThisSession = false;

    private AppUpdater() {}

    public static void checkInBackground(final Activity activity, final String platform) {
        if (activity == null || checkedThisSession) return;
        checkedThisSession = true;
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override
            public void run() {
                Executors.newSingleThreadExecutor().execute(new Runnable() {
                    @Override
                    public void run() {
                        runCheck(activity, platform);
                    }
                });
            }
        }, 6500);
    }

    private static void runCheck(final Activity activity, final String platform) {
        try {
            PackageInfo pInfo = activity.getPackageManager().getPackageInfo(activity.getPackageName(), 0);
            long currentCode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                ? pInfo.getLongVersionCode()
                : pInfo.versionCode;

            HttpURLConnection conn = (HttpURLConnection) new URL(VERSION_ENDPOINT + platform).openConnection();
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(8000);
            if (conn.getResponseCode() != 200) return;

            BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();

            JSONObject json = new JSONObject(sb.toString());
            long remoteCode = json.optLong("version_code", 0);
            String apkUrl = json.optString("apk_url", "");
            String expectedSha = json.optString("sha256", "");
            String remoteName = json.optString("version_name", "");

            if (remoteCode <= currentCode || apkUrl.isEmpty()) return;

            final String fApkUrl = apkUrl;
            final String fExpectedSha = expectedSha;
            final String fRemoteName = remoteName;
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    if (activity.isFinishing()) return;
                    new AlertDialog.Builder(activity)
                        .setTitle("Actualización disponible")
                        .setMessage("Hay una nueva versión de VScreenS (" + fRemoteName + ") lista para instalar sin perder tu configuración.")
                        .setPositiveButton("Actualizar ahora", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                Toast.makeText(activity, "Descargando actualización...", Toast.LENGTH_SHORT).show();
                                Executors.newSingleThreadExecutor().execute(new Runnable() {
                                    @Override
                                    public void run() {
                                        downloadAndInstall(activity, fApkUrl, fExpectedSha, fRemoteName);
                                    }
                                });
                            }
                        })
                        .setNegativeButton("Más tarde", null)
                        .setCancelable(true)
                        .show();
                }
            });
        } catch (Exception ignored) {
        }
    }

    private static void downloadAndInstall(final Activity activity, String apkUrl, String expectedSha, String remoteName) {
        try {
            File outFile = new File(activity.getCacheDir(), "vscreens_update.apk");
            if (outFile.exists()) outFile.delete();

            HttpURLConnection dl = (HttpURLConnection) new URL(apkUrl).openConnection();
            dl.setConnectTimeout(15000);
            dl.setReadTimeout(60000);
            if (dl.getResponseCode() != 200) return;

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = dl.getInputStream(); FileOutputStream fos = new FileOutputStream(outFile)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    fos.write(buf, 0, n);
                    md.update(buf, 0, n);
                }
            }

            if (!expectedSha.isEmpty()) {
                byte[] digest = md.digest();
                StringBuilder hex = new StringBuilder();
                for (byte b : digest) hex.append(String.format("%02x", b));
                if (!expectedSha.equalsIgnoreCase(hex.toString())) {
                    outFile.delete();
                    return;
                }
            }

            final File readyApk = outFile;
            final String verLabel = remoteName;
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    installApk(activity, readyApk, verLabel);
                }
            });
        } catch (Exception ignored) {
        }
    }

    private static void installApk(Activity activity, File apkFile, String verLabel) {
        if (activity.isFinishing()) return;
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    && !activity.getPackageManager().canRequestPackageInstalls()) {
                Toast.makeText(activity, "Autoriza a VScreenS para instalar actualizaciones automáticas.", Toast.LENGTH_LONG).show();
                Intent perm = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + activity.getPackageName()));
                perm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                activity.startActivity(perm);
                return;
            }
            Uri uri = FileProvider.getUriForFile(activity, activity.getPackageName() + ".fileprovider", apkFile);
            Intent install = new Intent(Intent.ACTION_VIEW);
            install.setDataAndType(uri, "application/vnd.android.package-archive");
            install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            if (!verLabel.isEmpty()) {
                Toast.makeText(activity, "Actualizando a VScreenS " + verLabel + "...", Toast.LENGTH_SHORT).show();
            }
            activity.startActivity(install);
        } catch (Exception ignored) {
        }
    }
}

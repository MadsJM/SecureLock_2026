package com.example.securelock;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Base64;
import android.util.Log;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.concurrent.Executor;

import org.json.JSONObject;

public class MainActivity extends AppCompatActivity {

    private static final String TAG = "SecureLock";
    // OBS: Skift til din laptops IP — samme som SERVER_URL i main.py
    private static final String SERVER_URL = "http://192.168.1.100:5000";
    private static final String USER_ID = "mads";

    // Statisk reference, så HCE-servicen kan kalde signWithBiometrics()
    private static MainActivity activeInstance;
    public static MainActivity getActiveInstance() {
        return activeInstance;
    }

    private SharedPreferences prefs;
    private TextView statusText;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        prefs = getSharedPreferences("securelock", MODE_PRIVATE);
        statusText = findViewById(R.id.statusText);
        Button registerButton = findViewById(R.id.registerButton);

        if (!prefs.contains("private_key")) {
            generateAndSaveKeyPair();
        }

        registerButton.setOnClickListener(v -> registerOnServer());
        statusText.setText("Klar — hold telefonen op mod låsen for at åbne");
    }

    @Override
    protected void onResume() {
        super.onResume();
        activeInstance = this;
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (activeInstance == this) activeInstance = null;
    }

    // ---------- Nøglehåndtering ----------

    private void generateAndSaveKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair keyPair = generator.generateKeyPair();

            String privateKeyB64 = Base64.encodeToString(keyPair.getPrivate().getEncoded(), Base64.DEFAULT);
            String publicKeyB64  = Base64.encodeToString(keyPair.getPublic().getEncoded(),  Base64.DEFAULT);

            prefs.edit()
                    .putString("private_key", privateKeyB64)
                    .putString("public_key",  publicKeyB64)
                    .apply();
            Log.d(TAG, "Nøglepar genereret og gemt");
        } catch (Exception e) {
            Log.e(TAG, "Fejl ved generering: " + e.getMessage());
        }
    }

    public static PrivateKey loadPrivateKey(SharedPreferences prefs) throws Exception {
        String b64 = prefs.getString("private_key", null);
        byte[] bytes = Base64.decode(b64, Base64.DEFAULT);
        java.security.spec.PKCS8EncodedKeySpec spec = new java.security.spec.PKCS8EncodedKeySpec(bytes);
        return java.security.KeyFactory.getInstance("EC").generatePrivate(spec);
    }

    // ---------- Signering med biometri ----------

    public void signWithBiometrics(String nonce, SignatureCallback callback) {
        runOnUiThread(() -> {
            Executor executor = ContextCompat.getMainExecutor(this);

            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle("SecureLock")
                    .setSubtitle("Bekræft din identitet for at åbne døren")
                    .setNegativeButtonText("Annuller")
                    .build();

            BiometricPrompt prompt = new BiometricPrompt(this, executor,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            try {
                                PrivateKey privateKey = loadPrivateKey(prefs);
                                Signature sig = Signature.getInstance("SHA256withECDSA");
                                sig.initSign(privateKey);
                                sig.update(nonce.getBytes("UTF-8"));
                                byte[] signature = sig.sign();
                                String signatureB64 = Base64.encodeToString(signature, Base64.NO_WRAP);

                                statusText.setText("Signatur klar — sender til lås…");
                                callback.onSigned(signatureB64);
                            } catch (Exception e) {
                                Log.e(TAG, "Fejl ved signering: " + e.getMessage());
                                callback.onError("Signeringsfejl");
                            }
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            statusText.setText("Biometri mislykkedes — prøv igen");
                            callback.onError("Biometri fejlede");
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, CharSequence errString) {
                            statusText.setText("Annulleret");
                            callback.onError(errString.toString());
                        }
                    });

            prompt.authenticate(info);
        });
    }

    // ---------- Registrering på serveren ----------

    private void registerOnServer() {
        new Thread(() -> {
            try {
                String publicKeyB64 = prefs.getString("public_key", null);
                if (publicKeyB64 == null) {
                    runOnUiThread(() -> Toast.makeText(this,
                            "Ingen nøgle fundet — genstart appen", Toast.LENGTH_SHORT).show());
                    return;
                }

                String pem = "-----BEGIN PUBLIC KEY-----\n" + publicKeyB64 + "\n-----END PUBLIC KEY-----\n";

                JSONObject body = new JSONObject();
                body.put("user_id", USER_ID);
                body.put("public_key", pem);

                URL url = new URL(SERVER_URL + "/register");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setRequestProperty("Content-Type", "application/json");
                conn.setDoOutput(true);

                OutputStream os = conn.getOutputStream();
                os.write(body.toString().getBytes("UTF-8"));
                os.close();

                int responseCode = conn.getResponseCode();
                runOnUiThread(() -> {
                    if (responseCode == 200) {
                        statusText.setText("Registreret! Klar til brug.");
                    } else {
                        statusText.setText("Registrering fejlede (kode " + responseCode + ")");
                    }
                });

            } catch (Exception e) {
                Log.e(TAG, "Fejl ved registrering: " + e.getMessage());
                runOnUiThread(() -> statusText.setText("Kan ikke nå serveren"));
            }
        }).start();
    }

    public interface SignatureCallback {
        void onSigned(String signatureB64);
        void onError(String message);
    }
}

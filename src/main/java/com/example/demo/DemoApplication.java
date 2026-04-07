package com.example.demo;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;


@SpringBootApplication
public class DemoApplication {
	private static final String PEPPER = "UltraSecretPepper1234";	// variable de sistema

	public static void main(String[] args) throws Exception {
		String pass = "utn_2026";

		System.out.println("================== Tarea A ==================");

		System.out.println("MD5 1: " + md5(pass));
		System.out.println("MD5 2: " + md5(pass));

		System.out.println("--------------------------------");

		System.out.println("BCrypt:");
		BCrypt(pass, 4);
		BCrypt(pass, 10);
		BCrypt(pass, 15);

		System.out.println("--------------------------------");

		System.out.println("Argon2:");
		argon(pass);

		System.out.println("================== Tarea B ==================");

		String salt = generateSalt();
		String comb = pass + salt + PEPPER;
		String hash = sha256(comb);

		System.out.println("--- Registro ---");
		System.out.println("Contraseña original: " + pass);
		System.out.println("Salt: " + salt);
		System.out.println("Hash: " + hash);

		System.out.println("--- Línea DB ---");
		System.out.println("Usuario: user");
		System.out.println("Contraseña: " + hash);
	}

	public static String md5(String str) throws NoSuchAlgorithmException {
		MessageDigest md = MessageDigest.getInstance("MD5");
		byte[] hash = md.digest(str.getBytes());
		return HexFormat.of().formatHex(hash);
	}

	public static void BCrypt(String pass, int strength) {
		BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(strength);

		long start = System.currentTimeMillis();
		String hash = encoder.encode(pass);
		long end = System.currentTimeMillis();

		System.out.println("Rounds: " + strength);
		System.out.println("Hash: " + hash);
		System.out.println("Tiempo: " + (end - start) + " ms\n");
	}

	public static void argon(String pass) {
		Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(
				16,     // salt length
				32,     // hash length
				1,      // parallelism
				1 << 15, // memory (32 MB)
				2       // iterations
		);

		long start = System.currentTimeMillis();
		String hash = encoder.encode(pass);
		long end = System.currentTimeMillis();

		System.out.println("Hash: " + hash);
		System.out.println("Tiempo: " + (end - start) + " ms\n");
	}

	public static String generateSalt() {
		byte[] salt = new byte[16]; // 16 bytes = estándar
		new SecureRandom().nextBytes(salt);
		return Base64.getEncoder().encodeToString(salt);
	}

	public static String sha256(String input) throws Exception {
		MessageDigest md = MessageDigest.getInstance("SHA-256");
		byte[] hash = md.digest(input.getBytes());
		return HexFormat.of().formatHex(hash);
	}
}

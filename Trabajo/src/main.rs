use rsa::{
    RsaPrivateKey, 
    RsaPublicKey,
    pss::BlindedSigningKey, // 👈 Importação CRUCIAL para o método .sign()
    signature::{
        RandomizedSigner, // 👈 Trait que fornece o método .sign()
        Verifier,         // 👈 Trait que fornece o método .verify()
    },
    errors::Result as RsaResult,
};
use rand::rngs::OsRng;
use sha2::Sha256; 

fn main() -> RsaResult<()> {
    const BITS: usize = 2048; 
    let mut rng = OsRng;

    println!("Iniciando a geração do par de chaves RSA de {} bits para assinatura...", BITS);

    // Geração de Chaves
    let private_key = RsaPrivateKey::new(&mut rng, BITS)
        .expect("Falha ao gerar a chave privada");
    let public_key = RsaPublicKey::from(&private_key);

    println!("✅ Par de chaves gerado com sucesso.");

    let message = "Esta é a mensagem original que será assinada digitalmente.";
    let message_bytes = message.as_bytes();
    
    println!("\n--- Processo de Assinatura Digital ---");
    println!("Mensagem a Assinar: '{}'", message);

    // --- CORREÇÃO DO ERRO .sign() ---
    
    // 1. Crie o objeto de assinatura segura (BlindedSigningKey) a partir da chave privada.
    // Isso implementa a trait RandomizedSigner, que contém o método .sign().
    let signing_key = BlindedSigningKey::<Sha256>::new(private_key);

    // 2. Assinatura
    // O método .sign() agora está disponível através do RandomizedSigner implementado pela BlindedSigningKey.
    let signature = signing_key
        .sign(&mut rng, message_bytes) // 👈 Linha corrigida
        .expect("Falha ao criar a assinatura");

    println!("Assinatura Gerada ({} bytes): {:?}", signature.len(), &signature[0..20]); 

    // --- Verificação da Assinatura ---
    
    // 3. Crie o objeto de verificação (VerifyingKey)
    let verifying_key = public_key.into_verifying_key();
    
    // 4. Verificação (Por um Receptor)
    match verifying_key.verify(message_bytes, &signature) {
        Ok(()) => {
            println!("\nSucesso na Verificação: A assinatura é válida e a mensagem não foi alterada!");
        },
        Err(e) => {
            println!("\nFalha na Verificação: A assinatura é inválida. Erro: {:?}", e);
        }
    }

    // --- Testando a Integridade (Simulando uma Alteração) ---
    
    println!("\n--- Simulação de Mensagem Alterada ---");
    let forged_message = "Esta mensagem foi alterada.";
    let forged_message_bytes = forged_message.as_bytes();
    
    println!("Mensagem Falsa (Forjada): '{}'", forged_message);

    // Tenta verificar a assinatura original com a mensagem forjada.
    match verifying_key.verify(forged_message_bytes, &signature) {
        Ok(()) => {
            println!("\nERRO DE SEGURANÇA: A assinatura foi aceita para a mensagem forjada!");
        },
        Err(_) => {
            println!("\nSucesso na Detecção: A verificação falhou. A alteração na mensagem foi detectada!");
        }
    }

    Ok(())
}

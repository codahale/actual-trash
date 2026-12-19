// Return the first signer index for each distinct match, in signature order.
pub fn expected_signers(signer_ids: &[usize], signature_ids: &[usize]) -> Vec<usize> {
    let mut expected = Vec::new();
    for id in signature_ids {
        if let Some(i) = signer_ids.iter().position(|candidate| candidate == id)
            && !expected.contains(&i)
        {
            expected.push(i);
        }
    }
    expected
}

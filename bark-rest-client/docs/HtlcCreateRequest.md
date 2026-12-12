# HtlcCreateRequest

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**amount_sat** | **i64** | The amount of the HTLC (in satoshis). | 
**claim_pubkey** | **String** | The claim public key that the claimer gave to the payer. | 
**htlc_expiry** | **i32** | The block height after which the payer can take the refund. It must be above the chain tip and below the expiry height of the VTXOs that fund the HTLC. | 
**payment_hash** | **String** | The payment hash of the HTLC, hex-encoded. The claimer claims the HTLC with the preimage of this hash. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)



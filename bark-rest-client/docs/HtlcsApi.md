# \HtlcsApi

All URIs are relative to *http://localhost*

Method | HTTP request | Description
------------- | ------------- | -------------
[**claim**](HtlcsApi.md#claim) | **POST** /api/v1/htlcs/claim | Claim an HTLC
[**claim_pubkey**](HtlcsApi.md#claim_pubkey) | **POST** /api/v1/htlcs/claim-pubkey | Generate a claim public key
[**create**](HtlcsApi.md#create) | **POST** /api/v1/htlcs/create | Create an HTLC
[**get_preimage**](HtlcsApi.md#get_preimage) | **GET** /api/v1/htlcs/preimages/{payment_hash} | Get the preimage of an HTLC
[**list_vtxos**](HtlcsApi.md#list_vtxos) | **GET** /api/v1/htlcs/vtxos | List HTLC VTXOs



## claim

> Vec<models::VtxoInfo> claim(htlc_claim_request)
Claim an HTLC

Claims an HTLC as its claimer by revealing the preimage to the Ark server, which co-signs the claim into spendable VTXOs of this wallet. Takes every HTLC VTXO of the HTLC, as the payer got them from the create endpoint. The claim shows up in the history as a `bark.htlc` movement of kind `receive`. Once the request reached the Ark server, the wallet does not give up on the HTLC. If this call fails, the movement stays pending and the background daemon tries the claim again; the same request can also be sent again. The claim only fails when the payer took the refund first. If the Ark server does not co-sign in time, the wallet starts an emergency exit of the HTLC VTXOs.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**htlc_claim_request** | [**HtlcClaimRequest**](HtlcClaimRequest.md) |  | [required] |

### Return type

[**Vec<models::VtxoInfo>**](VtxoInfo.md)

### Authorization

[bearer](../README.md#bearer)

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## claim_pubkey

> models::HtlcClaimPubkeyResponse claim_pubkey()
Generate a claim public key

Generates a new public key of this wallet for the claimer side of an HTLC. The claimer gives it to the payer, who passes it to the create endpoint. Each call returns a new key.

### Parameters

This endpoint does not need any parameter.

### Return type

[**models::HtlcClaimPubkeyResponse**](HtlcClaimPubkeyResponse.md)

### Authorization

[bearer](../README.md#bearer)

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## create

> Vec<models::HtlcVtxoInfo> create(htlc_create_request)
Create an HTLC

Creates an HTLC between two Ark users, with this wallet as the payer. The claimer can claim the amount with the preimage of the payment hash. The response holds the HTLC VTXOs: hand the `encoded` value of every one of them to the claimer. There is one HTLC VTXO for each VTXO that funds the HTLC. The HTLC shows up in the history as a `bark.htlc` movement of kind `send` that is pending until the HTLC is settled. The background daemon settles it: when the claimer claimed the HTLC, the movement succeeds and the preimage endpoint returns the preimage. After `htlc_expiry` the daemon takes the refund and the movement fails without a change in balance.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**htlc_create_request** | [**HtlcCreateRequest**](HtlcCreateRequest.md) |  | [required] |

### Return type

[**Vec<models::HtlcVtxoInfo>**](HtlcVtxoInfo.md)

### Authorization

[bearer](../README.md#bearer)

### HTTP request headers

- **Content-Type**: application/json
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## get_preimage

> models::HtlcPreimageResponse get_preimage(payment_hash)
Get the preimage of an HTLC

Returns the preimage of a payment hash, if the wallet knows it. The payer of an HTLC gets the preimage from the Ark server once the claimer claimed the HTLC and the background daemon noticed the claim, so for the payer `preimage` is present once the `send` movement of the HTLC is successful. This is a read from the wallet's database, so it does not trigger a sync.

### Parameters


Name | Type | Description  | Required | Notes
------------- | ------------- | ------------- | ------------- | -------------
**payment_hash** | **String** | The payment hash of the HTLC | [required] |

### Return type

[**models::HtlcPreimageResponse**](HtlcPreimageResponse.md)

### Authorization

[bearer](../README.md#bearer)

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


## list_vtxos

> Vec<models::HtlcVtxoInfo> list_vtxos()
List HTLC VTXOs

Returns the HTLC VTXOs in the wallet that are not spent yet: the ones of HTLCs that this wallet created and that are not settled, and the ones of HTLCs that this wallet is still claiming.

### Parameters

This endpoint does not need any parameter.

### Return type

[**Vec<models::HtlcVtxoInfo>**](HtlcVtxoInfo.md)

### Authorization

[bearer](../README.md#bearer)

### HTTP request headers

- **Content-Type**: Not defined
- **Accept**: application/json

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)


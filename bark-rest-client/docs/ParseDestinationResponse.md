# ParseDestinationResponse

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**amount_sat** | Option<**i64**> | The amount the destination asks for (in satoshis), if it carries one | [optional]
**label** | Option<**String**> | The label of a BIP 321 URI | [optional]
**message** | Option<**String**> | The message of a BIP 321 URI, or the description of an invoice or offer | [optional]
**options** | [**Vec<models::PaymentOption>**](PaymentOption.md) | The payment methods the destination offers. Options are grouped by type, not listed in the order they appear in a BIP 321 URI. | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)



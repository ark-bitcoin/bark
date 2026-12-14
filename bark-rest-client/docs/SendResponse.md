# SendResponse

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**message** | **String** | Success message | 
**movement_id** | Option<**i32**> | The movement that records this payment in the wallet history, when the destination resolved to an Ark or lightning payment. | [optional]
**payment_hash** | Option<**String**> | The payment hash, when the destination resolved to a lightning payment. Can be used to poll the payment status. | [optional]

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)



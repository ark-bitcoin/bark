# PaymentOption

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**errors** | [**Vec<models::PaymentOptionError>**](PaymentOptionError.md) | Problems that make this option unusable, such as a network mismatch. The option can only be paid when this list is empty. | 
**expires_at** | Option<**String**> | When a lightning invoice expires and can no longer be paid. Empty for every other method. Parsing doesn't check the expiry, so this can be in the past. | [optional]
**is_default** | **bool** | Whether the `send` endpoint picks this option when no `method` is given | 
**kind** | Option<[**models::PaymentMethodKind**](PaymentMethodKind.md)> | The kind of the payment method. Pass it as `method` to the `send` endpoint to pay with this kind of option; `send` pays the first usable option of that kind. Empty for a method `send` can't pay, such as an Arkade address. Such an option always has errors. | [optional]
**method** | [**models::PaymentMethod**](PaymentMethod.md) | The payment method | 
**payment_hash** | Option<**String**> | The payment hash of a lightning invoice. Empty for every other method, including an offer, a lightning address or LNURL, because those only resolve to an invoice when paid. | [optional]
**requires_amount** | **bool** | Whether paying with this option needs an `amount_sat` because neither the destination nor the payment method carries an amount | 
**supports_comment** | **bool** | Whether this option supports a comment | 

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)



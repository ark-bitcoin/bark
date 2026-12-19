mod pool;
mod tree;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::secp256k1::{schnorr, PublicKey, Secp256k1, SecretKey};
use bitcoin::{Transaction, Txid};

use ark::{ServerVtxo, VtxoPolicy, VtxoRequest};
use ark::cosigner::CosignerStrategy;
use ark::offboard::OffboardForfeitResult;
use ark::integration::{TokenStatus, TokenType};
use ark::lightning::{AsPaymentHash, Invoice, PaymentHash, Preimage};
use ark::board::{BoardRegisterAttestation, UncheckedBoardParams};
use ark::mailbox::{BlindedMailboxIdentifier, MailboxIdentifier, MailboxType};
use ark::rounds::RoundId;
use ark::test_util::VTXO_VECTORS;
use ark::tree::signed::{UnlockHash, UnlockPreimage};

use bitcoin::hashes::{sha256, Hash};
use bark::lightning_invoice::{Bolt11Invoice, Currency, InvoiceBuilder, PaymentSecret};
use bitcoin_ext::{BlockDelta, BlockHeight, BlockRef};
use cln_rpc::listsendpays_request::ListsendpaysIndex;

use server::database::{BlockTable, Db, MailboxPayload};
use server::database::board::{self, BoardRegistration};
use server::database::data_migrations::backfill_cln_hold;
use server::database::hold::{self, ClnHoldStatus, NewClnHold};
use server::database::htlc_vtxo::{self, HtlcDirection, HtlcResolution};
use server::database::tree::VtxoTreeUpdate;
use server::database::ln::LightningHtlcSubscriptionStatus;
use server::database::vtxopool::PoolVtxo;
use server::database::xpay::{self, ClnXpayOutcome, ClnXpayStatus, NewClnXpay};
use server::filters;
use server::filters::Filters;
use server::ln::LightningFailureKind;
use server::ln::settler::HtlcSettler;
use server::nursery::NurseryTxKind;
use server::secret::Secret;
use server::sync::{BlockData, ChainEventListener};
use server::system::RuntimeManager;
use server::watchman::FrontierChainListener;
use server::wallet::WalletKind;

use ark_testing::{sat, TestContext};
use server::database::rounds::StoredRoundOutput;

#[tokio::test]
async fn upsert_vtxo() {
	let mut ctx = TestContext::new_minimal("postgresd/upsert_vtxo").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Create a few dummy vtxo's
	let vtxo1 = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	let vtxo2 = ServerVtxo::from(VTXO_VECTORS.round1_vtxo.clone());
	let vtxo3 = ServerVtxo::from(VTXO_VECTORS.arkoor_htlc_out_vtxo.clone());

	db.write(async |t| t.upsert_vtxos([vtxo1.clone(), vtxo2.clone()]).await).await.expect("Query succeeded");
	db.read(async |t| t.get_user_vtxos_by_id(&[vtxo1.id(), vtxo2.id()]).await).await.expect("Query succeeded");
	db.read(async |t| t.get_user_vtxos_by_id(&[vtxo3.id()]).await).await.expect_err("Query Failed because 3 isn't in the db yet");

	// It shouldn't complain if vtxo2 is already present
	db.write(async |t| t.upsert_vtxos([vtxo2.into(), vtxo3.clone()]).await).await.expect("Query succeeded");
}


#[tokio::test]
async fn lightning_invoice() {
	let mut ctx = TestContext::new_minimal("postgresd/lightning_node").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let dummy_public_key = PublicKey::from_str("038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354")
		.expect("Failed to create dummy pubkey");

	let (lightning_node_id, _dt) = db.write(async |t| t.register_lightning_node(&dummy_public_key).await).await.unwrap();
	assert_ne!(lightning_node_id, 0);
	let (lightning_node_id2, _dt) = db.write(async |t| t.register_lightning_node(&dummy_public_key).await).await.unwrap();
	assert_eq!(lightning_node_id, lightning_node_id2);

	db.write(async |t| t.store_lightning_payment_index(lightning_node_id, ListsendpaysIndex::Created, 1).await).await.unwrap();
	db.write(async |t| t.store_lightning_payment_index(lightning_node_id, ListsendpaysIndex::Updated, 2).await).await.unwrap();

	let payment_indexes = db.read(async |t| t.get_lightning_payment_indexes(lightning_node_id).await).await.unwrap().unwrap();
	assert_eq!(payment_indexes.created_index, 1);
	assert_eq!(payment_indexes.updated_index, 2);
}


#[tokio::test]
async fn integration() {
	let mut ctx = TestContext::new_minimal("postgresd/integration").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let integration_second = db.write(async |t| t.store_integration("second").await).await.unwrap();
	assert_ne!(integration_second.id, 0);

	let integration_second = db.read(async |t| t.get_integration_by_name("second").await).await.unwrap()
		.expect("Second's integration not found in database");
	assert_ne!(integration_second.id, 0);

	let integration_second = db.read(async |t| t.get_integration_by_id(integration_second.id).await).await.unwrap()
		.expect("Second's integration not found in database");
	assert_ne!(integration_second.id, 0);
	assert_eq!(integration_second.deleted_at, None);

	let integration_second = db.write(async |t| t.delete_integration(integration_second.id).await).await.unwrap();
	assert_ne!(integration_second.deleted_at, None);

	let integration_third = db.write(async |t| t.store_integration("third").await).await.unwrap();
	assert_ne!(integration_third.id, 0);

	let api_key = uuid::Uuid::new_v4();
	let integration_api_key_second = db.write(async |t| t.store_integration_api_key(
		"second_api_key",
		api_key,
		&filters::Filters::new(),
		integration_second.id,
		jiff::Timestamp::now(),
	).await).await.unwrap();
	assert_ne!(integration_api_key_second.id, 0);

	let integration_api_key_second = db.read(async |t| t.get_integration_api_key_by_api_key(api_key).await).await.unwrap()
		.expect("Second's integration API key not found in database");
	assert_ne!(integration_api_key_second.id, 0);
	assert_eq!(integration_api_key_second.deleted_at, None);
	assert!(integration_api_key_second.filters.is_empty());

	let integration_api_key_second = db.read(async |t| t.get_integration_api_key_by_name(
		integration_second.name.as_str(), integration_api_key_second.name.as_str(),
	).await).await.unwrap()
		.expect("Second's integration API key not found in database");
	assert_ne!(integration_api_key_second.id, 0);
	assert_eq!(integration_api_key_second.deleted_at, None);
	assert!(integration_api_key_second.filters.is_empty());

	let integration_api_key_second = db.write(async |t| t.update_integration_api_key(
		integration_api_key_second,
		&Filters::init(vec!["127.0.0.1".to_string()], vec!["localhost".to_string()]),
	).await).await.unwrap();
	assert!(!integration_api_key_second.filters.is_empty());

	let integration_api_key_second = db.write(async |t| t.delete_integration_api_key(
		integration_api_key_second.id,
		integration_api_key_second.updated_at,
	).await).await.unwrap();
	assert_ne!(integration_api_key_second.deleted_at, None);

	let integration_api_key_third = db.write(async |t| t.store_integration_api_key(
		"third_api_key", uuid::Uuid::new_v4(), &filters::Filters::new(), integration_third.id, jiff::Timestamp::now()
	).await).await.unwrap();
	assert_ne!(integration_api_key_third.integration_id, 0);

	let integration_token_config_second = db.write(async |t| t.store_integration_token_config(
		TokenType::SingleUseBoard,
		1,
		2,
		integration_second.id,
	).await).await.unwrap();
	assert_ne!(integration_token_config_second.id, 0);
	assert_eq!(integration_token_config_second.maximum_open_tokens, 1);
	assert_eq!(integration_token_config_second.active_seconds, 2);
	assert_eq!(integration_token_config_second.integration_id, integration_second.id);
	let integration_token_config_second = db.write(async |t| t.update_integration_token_config(
		integration_token_config_second,
		10,
		11,
	).await).await.unwrap();
	assert_eq!(integration_token_config_second.maximum_open_tokens, 10);
	assert_eq!(integration_token_config_second.active_seconds, 11);

	let token = uuid::Uuid::new_v4().to_string();
	let tomorrow = jiff::Timestamp::now() + Duration::from_secs(24 * 3600);
	let integration_token_third = db.write(async |t| t.store_integration_token(
		token.as_str(), TokenType::SingleUseBoard, TokenStatus::Unused, tomorrow,
		&filters::Filters::new(),
		integration_third.id, integration_api_key_third.id,
	).await).await.unwrap();
	assert_ne!(integration_token_third.id, 0);

	let integration_token_third = db.read(async |t| t.get_integration_token(token.as_str()).await).await.unwrap()
		.expect("Token is not found in database");
	assert_eq!(integration_token_third.integration_id, integration_third.id);

	let count = db.read(async |t| t.count_open_integration_tokens(integration_third.id, TokenType::SingleUseBoard).await).await.unwrap();
	assert_eq!(count, 1);

	let integration_token_third = db.write(async |t| t.update_integration_token(
		integration_token_third,
		integration_api_key_second.id,
		TokenStatus::Used,
		&Filters::init(
			Vec::from(&["127.0.0.1".to_string()]),
			Vec::from(&["localhost".to_string()]),
		),
	).await).await.unwrap();
	assert_eq!(integration_token_third.integration_id, integration_third.id);
	assert_ne!(integration_token_third.status, TokenStatus::Unused);
	assert!(!integration_token_third.filters.is_empty());

	let count = db.read(async |t| t.count_open_integration_tokens(integration_third.id, TokenType::SingleUseBoard).await).await.unwrap();
	assert_eq!(count, 0);
}

#[tokio::test]
async fn block_database_crud() {
	let mut ctx = TestContext::new_minimal("postgresd/block_db_crud").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Construct some mock block refs
	let hash1 = bitcoin::BlockHash::from_str("0000000000000000000670ab57e8c1a4637b22d1d56e4c2837d08ec9a61e7777").unwrap();
	let block1 = BlockRef {
		height: BlockHeight::new(1),
		hash: hash1,
	};

	let hash2 = bitcoin::BlockHash::from_str("00000000000000000003acbe2c55c3b2ee3421fd4b726e2f8ef6e7ef1ecc4777").unwrap();
	let block2 = BlockRef {
		height: BlockHeight::new(2),
		hash: hash2,
	};

	// Initially no blocks
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(1)).await).await.unwrap().is_none());
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(2)).await).await.unwrap().is_none());

	// Initially no tip
	assert!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap().is_none());

	// Store first block
	db.write(async |t| t.store_block(BlockTable::Captaind, &block1).await).await.expect("Store block1");
	{
		let stored = db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(1)).await).await.unwrap().expect("block1 present");
		assert_eq!(stored.height, block1.height);
		assert_eq!(stored.hash, block1.hash);
		assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap(), Some(block1.clone()));
	}

	// Store second block
	db.write(async |t| t.store_block(BlockTable::Captaind, &block2).await).await.expect("Store block2");
	{
		let stored = db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(2)).await).await.unwrap().expect("block2 present");
		assert_eq!(stored.height, block2.height);
		assert_eq!(stored.hash, block2.hash);
		assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap(), Some(block2.clone()));
	}

	// Try to add a conflicting block at block-height 2
	let hash2_conflict = bitcoin::BlockHash::from_str("11111111111111111111acbe2c55c3b2ee3421fd4b726e2f8ef6e7ef1ecc4777").unwrap();
	let block2_conflict = BlockRef {
		height: BlockHeight::new(2),
		hash: hash2_conflict,
	};

	let result = db.write(async |t| t.store_block(BlockTable::Captaind, &block2_conflict).await).await;
	assert!(result.is_err(), "Storing a conflicting block at the same height should error");

	// Remove blocks above height2 (block2 should still be there)
	db.write(async |t| t.remove_blocks_above(BlockTable::Captaind, BlockHeight::new(2)).await).await.expect("Remove above height2");
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(2)).await).await.unwrap().is_some()); // block2 still there
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(1)).await).await.unwrap().is_some()); // block1 still there
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap(), Some(block2.clone())); // Tip should be at block2

	// Remove blocks above height1 (block1 should still be there)
	db.write(async |t| t.remove_blocks_above(BlockTable::Captaind, BlockHeight::new(1)).await).await.expect("Remove above height1");
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(1)).await).await.unwrap().is_some()); // block1 still there
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap(), Some(block1.clone())); // Tip should be at block1
}

#[tokio::test]
async fn get_virtual_transaction_not_found() {
	let mut ctx = TestContext::new_minimal("postgresd/vtx_not_found").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Create a txid without inserting it
	let tx = Transaction {
		version: bitcoin::transaction::Version::non_standard(99),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let txid = tx.compute_txid();

	// Verify returns Ok(None) for non-existent txid
	let result = db.read(async |t| t.get_virtual_transaction_by_txid(txid).await).await
		.expect("Query should not error");
	assert!(result.is_none(), "Non-existent txid should return None");
}

#[tokio::test]
async fn get_first_unsigned_virtual_transaction() {
	let mut ctx = TestContext::new_minimal("postgresd/get_first_unsigned_vtx").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Create 3 transactions with different txids
	let tx1 = Transaction {
		version: bitcoin::transaction::Version::non_standard(1),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let tx2 = Transaction {
		version: bitcoin::transaction::Version::non_standard(2),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let tx3 = Transaction {
		version: bitcoin::transaction::Version::non_standard(3),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let tx_nonexistent = Transaction {
		version: bitcoin::transaction::Version::non_standard(99),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};

	let txid1 = tx1.compute_txid();
	let txid2 = tx2.compute_txid();
	let txid3 = tx3.compute_txid();
	let txid_nonexistent = tx_nonexistent.compute_txid();

	// tx1: signed, tx2: unsigned, tx3: signed
	let update = VtxoTreeUpdate::new()
		.upsert_signed_tx([tx1.clone(), tx3.clone()])
		.upsert_unsigned_tx([txid2]);
	db.write(async |t| t.execute_vtxo_tree_update(update).await).await.unwrap();

	// Test case 1: [tx1, tx2, tx3] -> Some(tx2)
	let result = db.read(async |t| t.get_first_unsigned_virtual_transaction(&[txid1, txid2, txid3]).await).await.unwrap();
	assert_eq!(result, Some(txid2), "Should find unsigned tx2");

	// Test case 2: [tx1, tx3] -> None (all signed)
	let result = db.read(async |t| t.get_first_unsigned_virtual_transaction(&[txid1, txid3]).await).await.unwrap();
	assert_eq!(result, None, "All signed should return None");

	// Test case 3: [tx_nonexistent] -> None (doesn't exist)
	let result = db.read(async |t| t.get_first_unsigned_virtual_transaction(&[txid_nonexistent]).await).await.unwrap();
	assert_eq!(result, None, "Non-existent should return None");

	// Test case 4: [] (empty) -> None
	let result = db.read(async |t| t.get_first_unsigned_virtual_transaction(&[]).await).await.unwrap();
	assert_eq!(result, None, "Empty input should return None");

	// Test case 5: [tx_nonexistent, tx2] -> Some(tx2)
	let result = db.read(async |t| t.get_first_unsigned_virtual_transaction(&[txid_nonexistent, txid2]).await).await.unwrap();
	assert_eq!(result, Some(txid2), "Should find unsigned tx2, ignoring non-existent");
}

#[tokio::test]
async fn upsert_vtxos_with_txid() {
	let mut ctx = TestContext::new_minimal("postgresd/vtxos_with_txid").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Create vtxos using VTXO_VECTORS
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());

	// Upsert vtxos
	db.write(async |t| t.upsert_vtxos([vtxo.clone()]).await).await.expect("Failed to upsert vtxo");

	// Retrieve vtxos and verify they exist
	let vtxos = db.read(async |t| t.get_user_vtxos_by_id(&[vtxo.id()]).await).await.expect("Failed to get vtxo");
	assert_eq!(vtxos.len(), 1);

	// Query raw DB to check vtxo_txid column
	let db_client = ctx.postgres_manager().database_client(Some(&ctx.test_name)).await;
	let row = db_client.query_one(
		"SELECT vtxo_txid FROM vtxo WHERE vtxo_id = $1",
		&[&vtxo.id().to_string()]
	).await.expect("Failed to query raw DB");

	let vtxo_txid: String = row.get("vtxo_txid");

	// Verify value matches vtxo.point().txid
	assert_eq!(vtxo_txid, vtxo.point().txid.to_string(),
		"vtxo_txid should match vtxo.point().txid");
}

#[tokio::test]
async fn block_table_independence() {
	let mut ctx = TestContext::new_minimal("postgresd/block_table_independence").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Create test blocks with different hashes at the same height
	let hash_captaind = bitcoin::BlockHash::from_str("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f").unwrap();
	let hash_watchmand = bitcoin::BlockHash::from_str("0000000000000000000065bda8f8a88f2e1e00d9a6887a43d640e52a4c3b3a81").unwrap();

	let captaind_block_100 = BlockRef { height: BlockHeight::new(100), hash: hash_captaind };
	let watchmand_block_100 = BlockRef { height: BlockHeight::new(100), hash: hash_watchmand };

	// Initially both tables are empty
	assert!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap().is_none());
	assert!(db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await.unwrap().is_none());

	// Insert block 100 into captaind table
	db.write(async |t| t.store_block(BlockTable::Captaind, &captaind_block_100).await).await.expect("Store to captaind");

	// Verify isolation: captaind has it, watchmand doesn't
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap(), Some(captaind_block_100));
	assert_eq!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(100)).await).await.unwrap(), Some(captaind_block_100));
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await.unwrap(), None);
	assert_eq!(db.read(async |t| t.get_block_by_height(BlockTable::Watchmand, BlockHeight::new(100)).await).await.unwrap(), None);

	// Insert block 100 into watchmand table (different hash!)
	db.write(async |t| t.store_block(BlockTable::Watchmand, &watchmand_block_100).await).await.expect("Store to watchmand");

	// Verify both tables have independent data at the same height
	let captaind_retrieved = db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(100)).await).await.unwrap().unwrap();
	let watchmand_retrieved = db.read(async |t| t.get_block_by_height(BlockTable::Watchmand, BlockHeight::new(100)).await).await.unwrap().unwrap();

	assert_eq!(captaind_retrieved.hash, hash_captaind);
	assert_eq!(watchmand_retrieved.hash, hash_watchmand);
	assert_ne!(captaind_retrieved.hash, watchmand_retrieved.hash, "Tables should have different hashes at same height");

	// Add more blocks to test independent highest block tracking
	let captaind_block_101 = BlockRef { height: BlockHeight::new(101), hash: hash_captaind };
	let watchmand_block_102 = BlockRef { height: BlockHeight::new(102), hash: hash_watchmand };

	db.write(async |t| t.store_block(BlockTable::Captaind, &captaind_block_101).await).await.unwrap();
	db.write(async |t| t.store_block(BlockTable::Watchmand, &watchmand_block_102).await).await.unwrap();

	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap().unwrap().height, BlockHeight::new(101));
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await.unwrap().unwrap().height, BlockHeight::new(102));

	// Test independent removal
	db.write(async |t| t.remove_blocks_above(BlockTable::Captaind, BlockHeight::new(100)).await).await.unwrap();

	// Captaind should only have block 100 now
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Captaind).await).await.unwrap().unwrap().height, BlockHeight::new(100));
	assert_eq!(db.read(async |t| t.get_block_by_height(BlockTable::Captaind, BlockHeight::new(101)).await).await.unwrap(), None);

	// Watchmand should still have both blocks
	assert_eq!(db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await.unwrap().unwrap().height, BlockHeight::new(102));
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Watchmand, BlockHeight::new(100)).await).await.unwrap().is_some());
	assert!(db.read(async |t| t.get_block_by_height(BlockTable::Watchmand, BlockHeight::new(102)).await).await.unwrap().is_some());

	// Test independent lowest block tracking
	assert_eq!(db.read(async |t| t.get_lowest_block(BlockTable::Captaind).await).await.unwrap().unwrap().height, BlockHeight::new(100));
	assert_eq!(db.read(async |t| t.get_lowest_block(BlockTable::Watchmand).await).await.unwrap().unwrap().height, BlockHeight::new(100));
}

#[tokio::test]
async fn ban_vtxo() {
	let mut ctx = TestContext::new_minimal("postgresd/ban_vtxo").await;

	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Insert a vtxo
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	let vtxo_id = vtxo.id();
	db.write(async |t| t.upsert_vtxos(&[vtxo]).await).await.expect("upsert succeeded");

	// Initially no vtxos are banned
	let banned = db.read(async |t| t.list_banned_vtxos(BlockHeight::new(100)).await).await.expect("list succeeded");
	assert!(banned.is_empty(), "no vtxos should be banned initially");

	// The vtxo should not have a ban set
	let state = db.read(async |t| t.get_user_vtxos_by_id(&[vtxo_id]).await).await.expect("get succeeded")
		.into_iter().next().expect("vtxo found");
	assert!(state.banned_until_height.is_none());
	assert!(state.check_spendable(BlockHeight::new(100)).is_ok());

	// Ban the vtxo until block 200
	db.write(async |t| t.ban_vtxo(vtxo_id, BlockHeight::new(200)).await).await.expect("ban succeeded");

	// The vtxo should now be banned
	let state = db.read(async |t| t.get_user_vtxos_by_id(&[vtxo_id]).await).await.expect("get succeeded")
		.into_iter().next().expect("vtxo found");
	assert_eq!(state.banned_until_height, Some(200));
	assert!(state.check_spendable(BlockHeight::new(100)).is_err()); // tip 100 < ban 200
	assert!(state.check_spendable(BlockHeight::new(200)).is_ok()); // tip 200 >= ban 200

	// Should appear in the banned list
	let banned = db.read(async |t| t.list_banned_vtxos(BlockHeight::new(100)).await).await.expect("list succeeded");
	assert_eq!(banned.len(), 1);
	assert_eq!(banned[0].vtxo_id, vtxo_id);
	assert_eq!(banned[0].banned_until_height, BlockHeight::new(200));

	// Unban the vtxo
	db.write(async |t| t.unban_vtxo(vtxo_id).await).await.expect("unban succeeded");

	// The vtxo should no longer be banned
	let state = db.read(async |t| t.get_user_vtxos_by_id(&[vtxo_id]).await).await.expect("get succeeded")
		.into_iter().next().expect("vtxo found");
	assert!(state.banned_until_height.is_none());
	assert!(state.check_spendable(BlockHeight::new(100)).is_ok());

	// Banned list should be empty again
	let banned = db.read(async |t| t.list_banned_vtxos(BlockHeight::new(100)).await).await.expect("list succeeded");
	assert!(banned.is_empty());
}

#[tokio::test]
async fn pending_sweeps() {
	let mut ctx = TestContext::new_minimal("postgresd/pending_sweeps").await;

	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Initially empty
	let sweeps = db.read(async |t| t.fetch_pending_sweeps().await).await.unwrap();
	assert!(sweeps.is_empty(), "should start with no pending sweeps");

	let tx1 = Transaction {
		version: bitcoin::transaction::Version::non_standard(1),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let tx2 = Transaction {
		version: bitcoin::transaction::Version::non_standard(2),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let txid1 = tx1.compute_txid();
	let txid2 = tx2.compute_txid();

	// Store two sweeps
	db.write(async |t| t.store_pending_sweep(&txid1, &tx1).await).await.unwrap();
	db.write(async |t| t.store_pending_sweep(&txid2, &tx2).await).await.unwrap();

	// Inserting the same txid twice must fail due to the unique index on sweep.txid
	let err = db.write(async |t| t.store_pending_sweep(&txid1, &tx1).await).await.unwrap_err();
	let err_chain = format!("{:#}", err);
	assert!(
		err_chain.contains("duplicate key value violates unique constraint"),
		"expected unique constraint violation, got: {}", err_chain,
	);

	let sweeps = db.read(async |t| t.fetch_pending_sweeps().await).await.unwrap();
	assert_eq!(sweeps.len(), 2, "both sweeps should be pending");

	// Confirm one
	db.write(async |t| t.confirm_pending_sweep(&txid1).await).await.unwrap();
	let sweeps = db.read(async |t| t.fetch_pending_sweeps().await).await.unwrap();
	assert_eq!(sweeps.len(), 1, "one sweep confirmed, one still pending");
	assert!(!sweeps.contains_key(&txid1), "confirmed sweep should not appear");
	assert!(sweeps.contains_key(&txid2), "unconfirmed sweep should appear");

	// Abandon the remaining one
	db.write(async |t| t.abandon_pending_sweep(&txid2).await).await.unwrap();
	let sweeps = db.read(async |t| t.fetch_pending_sweeps().await).await.unwrap();
	assert!(sweeps.is_empty(), "all sweeps resolved");
}

fn dummy_tx(num: u32) -> Transaction {
	Transaction {
		version: bitcoin::transaction::Version::TWO,
		lock_time: bitcoin::absolute::LockTime::from_height(num).unwrap(),
		input: vec![],
		output: vec![],
	}
}

#[tokio::test]
async fn postgres_offboards() {
	let mut ctx = TestContext::new_minimal("postgresd/offboards").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	// Register the vtxo's transactions in the virtual transaction tree
	let signed_txs: Vec<_> = vtxo.transactions().map(|item| item.tx).collect();
	db.write(async |t| t.execute_vtxo_tree_update(VtxoTreeUpdate::new().upsert_signed_tx(signed_txs)).await).await.unwrap();

	// Initially no uncommitted offboards
	let uncommitted = db.read(async |t| t.get_uncommitted_offboards().await).await.unwrap();
	assert!(uncommitted.is_empty());

	let offboard_tx = dummy_tx(1);
	let offboard_txid = offboard_tx.compute_txid();

	// Register the offboard
	let forfeit_result = OffboardForfeitResult {
		forfeit_txs: vec![dummy_tx(2)],
		forfeit_vtxos: vec![],
		connector_tx: None,
		connector_vtxos: vec![],
	};
	db.write(async |t| t.register_offboard(&[&vtxo], &offboard_tx, &forfeit_result, 0, 0).await).await.unwrap();

	let uncommitted = db.read(async |t| t.get_uncommitted_offboards().await).await.unwrap();
	assert_eq!(uncommitted.len(), 1, "one uncommitted offboard");
	assert_eq!(uncommitted[0].txid, offboard_txid);

	// Mark the vtxo is spent (offboarded_in set), trying to offboard again should fail
	let offboard_tx2 = dummy_tx(3);
	let forfeit_result2 = OffboardForfeitResult {
		forfeit_txs: vec![dummy_tx(4)],
		forfeit_vtxos: vec![],
		connector_tx: None,
		connector_vtxos: vec![],
	};
	let result = db.write(async |t| t.register_offboard(&[&vtxo], &offboard_tx2, &forfeit_result2, 0, 0).await).await;
	assert!(result.is_err(), "double-offboard should fail");

	// Commit the offboard
	db.write(async |t| t.mark_offboard_committed(offboard_txid).await).await.unwrap();

	let uncommitted = db.read(async |t| t.get_uncommitted_offboards().await).await.unwrap();
	assert!(uncommitted.is_empty(), "no uncommitted offboards after commit");
}

#[tokio::test]
async fn nursery_txs() {
	fn h(v: u32) -> BlockHeight {
		BlockHeight::new(v)
	}

	let mut ctx = TestContext::new_minimal("postgresd/nursery_txs").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let tx = Transaction {
		version: bitcoin::transaction::Version::non_standard(42),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let txid = tx.compute_txid();

	// Hand the tx to the nursery.
	db.write(async |t| t.upsert_nursery_tx(&tx, NurseryTxKind::Round, h(100)).await).await.unwrap();
	let stored = db.read(async |t| t.get_nursery_raw_tx(txid).await).await.unwrap().unwrap();
	assert_eq!(stored.compute_txid(), txid);

	let active = db.read(async |t| t.get_active_nursery_txs(h(0)).await).await.unwrap();
	assert_eq!(active.len(), 1);
	assert_eq!(active[0].txid, txid);
	assert_eq!(active[0].kind, NurseryTxKind::Round);
	assert_eq!(active[0].confirm_target_height, h(100));
	assert_eq!(active[0].confirmed_at_height, None);
	let unconfirmed = db.read(async |t| t.get_unconfirmed_nursery_txs().await).await.unwrap();
	assert_eq!(unconfirmed, vec![(txid, NurseryTxKind::Round)]);

	// Upserting again keeps the original target.
	db.write(async |t| t.upsert_nursery_tx(&tx, NurseryTxKind::Round, h(200)).await).await.unwrap();
	let active = db.read(async |t| t.get_active_nursery_txs(h(0)).await).await.unwrap();
	assert_eq!(active.len(), 1);
	assert_eq!(active[0].confirm_target_height, h(100));

	// Confirm the tx: still active until it is deeply confirmed.
	assert!(db.write(async |t| t.set_nursery_tx_confirmed(txid, h(105)).await).await.unwrap());
	let active = db.read(async |t| t.get_active_nursery_txs(h(0)).await).await.unwrap();
	assert_eq!(active.len(), 1);
	assert_eq!(active[0].confirmed_at_height, Some(h(105)));
	assert!(db.read(async |t| t.get_active_nursery_txs(h(105)).await).await.unwrap().is_empty());
	assert!(db.read(async |t| t.get_unconfirmed_nursery_txs().await).await.unwrap().is_empty());

	// Recording the same confirmation again reports no change.
	assert!(!db.write(async |t| t.set_nursery_tx_confirmed(txid, h(105)).await).await.unwrap());

	// A confirmed tx can't be abandoned: it has to stay active in case
	// a reorg evicts its confirmation.
	assert!(db.write(async |t| t.abandon_nursery_tx(txid).await).await.unwrap().is_none());

	// A reorg unconfirms all txs confirmed after the fork point.
	assert!(db.write(async |t| t.clear_nursery_confirmations_after(h(105)).await).await.unwrap().is_empty());
	let reorged = db.write(async |t| t.clear_nursery_confirmations_after(h(104)).await).await.unwrap();
	assert_eq!(reorged, vec![(txid, NurseryTxKind::Round, h(105))]);
	let active = db.read(async |t| t.get_active_nursery_txs(h(105)).await).await.unwrap();
	assert_eq!(active.len(), 1);
	assert_eq!(active[0].confirmed_at_height, None);

	// Abandoning the tx removes it from the active set, and reports the
	// kind of the tx that was abandoned.
	let abandoned = db.write(async |t| t.abandon_nursery_tx(txid).await).await.unwrap();
	assert_eq!(abandoned, Some(NurseryTxKind::Round));
	assert!(db.read(async |t| t.get_active_nursery_txs(h(0)).await).await.unwrap().is_empty());
	assert!(db.read(async |t| t.get_unconfirmed_nursery_txs().await).await.unwrap().is_empty());

	// Abandoning twice or abandoning an unknown txid reports failure.
	assert!(db.write(async |t| t.abandon_nursery_tx(txid).await).await.unwrap().is_none());
	let unknown = Transaction {
		version: bitcoin::transaction::Version::non_standard(43),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	}.compute_txid();
	assert!(db.write(async |t| t.abandon_nursery_tx(unknown).await).await.unwrap().is_none());
}

#[tokio::test]
async fn ephemeral_tweaks() {
	let mut ctx = TestContext::new_minimal("postgresd/ephemeral_tweaks").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();
	let tweak_bytes = [1u8; 32];
	let tweak = bitcoin::secp256k1::Scalar::from_be_bytes(tweak_bytes).unwrap();

	// Not found initially
	assert!(db.read(async |t| t.fetch_ephemeral_tweak(pubkey).await).await.unwrap().is_none());

	// Store tweak with long lifetime
	db.write(async |t| t.store_ephemeral_tweak(pubkey, tweak, std::time::Duration::from_secs(3600)).await).await.unwrap();

	// Now found
	let fetched = db.read(async |t| t.fetch_ephemeral_tweak(pubkey).await).await.unwrap().unwrap();
	assert_eq!(fetched.to_be_bytes(), tweak_bytes);

	// Drop it
	let dropped = db.write(async |t| t.drop_ephemeral_tweak(pubkey).await).await.unwrap().unwrap();
	assert_eq!(dropped.to_be_bytes(), tweak_bytes);

	// Gone after drop
	assert!(db.read(async |t| t.fetch_ephemeral_tweak(pubkey).await).await.unwrap().is_none());

	// clean_expired removes nothing when table is empty
	db.write(async |t| t.clean_expired_ephemeral_tweaks().await).await.unwrap();
}

#[tokio::test]
async fn vtxo_mailbox() {
	let mut ctx = TestContext::new_minimal("postgresd/vtxo_mailbox").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();

	// Upsert the vtxo first (vtxo_mailbox has a FK on vtxo)
	let vtxo1 = VTXO_VECTORS.board_vtxo.clone();
	let vtxo2 = VTXO_VECTORS.round1_vtxo.clone();
	db.write(async |t| t.upsert_vtxos(&[
		ServerVtxo::from(vtxo1.clone()),
		ServerVtxo::from(vtxo2.clone()),
	]).await).await.unwrap();

	// Empty mailbox returns nothing
	let result = db.read(async |t| t.get_mailbox_entries(mailbox_id.clone(), 0, 10).await).await.unwrap();
	assert!(result.is_empty());

	// Store vtxo1 in mailbox (gets checkpoint 1)
	let cp1 = db.write(async |t| t.store_vtxos_in_mailbox(MailboxType::ArkoorReceive, mailbox_id.clone(), &[vtxo1.clone()]).await).await.unwrap()
		.expect("should return a checkpoint");

	// Fetch from checkpoint 0 – should return vtxo1
	let batches = db.read(async |t| t.get_mailbox_entries(mailbox_id.clone(), 0, 10).await).await.unwrap();
	assert_eq!(batches.len(), 1);
	assert_eq!(batches[0].checkpoint, cp1);
	let vtxos = match &batches[0].payload {
		MailboxPayload::Arkoor { vtxos } => vtxos,
		other => panic!("expected Arkoor payload, got {:?}", other),
	};
	assert_eq!(vtxos.len(), 1);
	assert_eq!(vtxos[0].id(), vtxo1.id());

	// Store vtxo2 in mailbox (gets checkpoint 2, ≥ cp1)
	let cp2 = db.write(async |t| t.store_vtxos_in_mailbox(MailboxType::ArkoorReceive, mailbox_id.clone(), &[vtxo2.clone()]).await).await.unwrap()
		.expect("should return a checkpoint");
	assert!(cp2 > cp1, "checkpoints should be monotonically increasing");

	// Fetch from checkpoint cp1 – should only return vtxo2 (beyond cp1)
	let batches = db.read(async |t| t.get_mailbox_entries(mailbox_id.clone(), cp1, 10).await).await.unwrap();
	assert_eq!(batches.len(), 1);
	assert_eq!(batches[0].checkpoint, cp2);
	let vtxos2 = match &batches[0].payload {
		MailboxPayload::Arkoor { vtxos } => vtxos,
		other => panic!("expected Arkoor payload, got {:?}", other),
	};
	assert_eq!(vtxos2[0].id(), vtxo2.id());
}

#[tokio::test]
async fn store_vtxos_in_mailbox_empty() {
	let mut ctx = TestContext::new_minimal("postgresd/vtxo_mailbox_empty").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();

	// Storing an empty slice returns None (no checkpoint allocated)
	let result = db.write(async |t| t.store_vtxos_in_mailbox(MailboxType::ArkoorReceive, mailbox_id, &[]).await).await.unwrap();
	assert!(result.is_none(), "empty vtxo list should return None");
}

#[tokio::test]
async fn store_vtxos_in_mailbox_duplicate() {
	let mut ctx = TestContext::new_minimal("postgresd/vtxo_mailbox_duplicate").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();

	let vtxo1 = VTXO_VECTORS.board_vtxo.clone();
	let vtxo2 = VTXO_VECTORS.round1_vtxo.clone();
	db.write(async |t| t.upsert_vtxos(&[
		ServerVtxo::from(vtxo1.clone()),
		ServerVtxo::from(vtxo2.clone()),
	]).await).await.unwrap();

	// First post stores vtxo1 and returns a checkpoint.
	let cp1 = db.write(async |t| t.store_vtxos_in_mailbox(MailboxType::ArkoorReceive, mailbox_id.clone(), &[vtxo1.clone()]).await).await.unwrap()
		.expect("should return a checkpoint");

	// Re-posting the same vtxo is ignored, not rejected: no error and no checkpoint.
	let dup = db.write(async |t| t.store_vtxos_in_mailbox(MailboxType::ArkoorReceive, mailbox_id.clone(), &[vtxo1.clone()]).await).await.unwrap();
	assert!(dup.is_none(), "duplicate vtxo should be ignored and return None");

	// A batch mixing a duplicate and a new vtxo still stores the new one.
	let cp2 = db.write(async |t| t.store_vtxos_in_mailbox(MailboxType::ArkoorReceive, mailbox_id.clone(), &[vtxo1.clone(), vtxo2.clone()]).await).await.unwrap()
		.expect("should return a checkpoint for the new vtxo");
	assert!(cp2 > cp1, "checkpoints should be monotonically increasing");

	// The mailbox holds exactly one copy of each vtxo.
	let batches = db.read(async |t| t.get_mailbox_entries(mailbox_id.clone(), 0, 10).await).await.unwrap();
	let stored: Vec<_> = batches.iter().flat_map(|b| match &b.payload {
		MailboxPayload::Arkoor { vtxos } => vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
		other => panic!("expected Arkoor payload, got {:?}", other),
	}).collect();
	assert_eq!(stored.len(), 2);
	assert!(stored.contains(&vtxo1.id()));
	assert!(stored.contains(&vtxo2.id()));
}

#[tokio::test]
async fn store_vtxo_ids_in_mailbox_duplicate() {
	let mut ctx = TestContext::new_minimal("postgresd/vtxo_id_mailbox_duplicate").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();

	let vtxo1 = VTXO_VECTORS.board_vtxo.clone();
	let vtxo2 = VTXO_VECTORS.round1_vtxo.clone();
	db.write(async |t| t.upsert_vtxos(&[
		ServerVtxo::from(vtxo1.clone()),
		ServerVtxo::from(vtxo2.clone()),
	]).await).await.unwrap();

	// First post stores vtxo1's ID and returns a checkpoint.
	let cp1 = db.write(async |t| t.store_vtxo_ids_in_mailbox(MailboxType::RecoveryVtxoId, mailbox_id.clone(), &[vtxo1.id()]).await).await.unwrap()
		.expect("should return a checkpoint");

	// Re-posting the same ID is ignored, not rejected: no error and no checkpoint.
	let dup = db.write(async |t| t.store_vtxo_ids_in_mailbox(MailboxType::RecoveryVtxoId, mailbox_id.clone(), &[vtxo1.id()]).await).await.unwrap();
	assert!(dup.is_none(), "duplicate vtxo ID should be ignored and return None");

	// A batch mixing a duplicate and a new ID still stores the new one.
	let cp2 = db.write(async |t| t.store_vtxo_ids_in_mailbox(MailboxType::RecoveryVtxoId, mailbox_id.clone(), &[vtxo1.id(), vtxo2.id()]).await).await.unwrap()
		.expect("should return a checkpoint for the new vtxo ID");
	assert!(cp2 > cp1, "checkpoints should be monotonically increasing");

	// The mailbox holds exactly one copy of each ID.
	// NB get_mailbox_entries only returns arkoor payloads, so read messages.
	let batches = db.read(async |t| t.get_mailbox_messages(mailbox_id.clone(), 0, 10).await).await.unwrap();
	let stored: Vec<_> = batches.iter().flat_map(|b| match &b.payload {
		MailboxPayload::RecoveryVtxoIds { vtxo_ids } => vtxo_ids.clone(),
		other => panic!("expected RecoveryVtxoIds payload, got {:?}", other),
	}).collect();
	assert_eq!(stored.len(), 2);
	assert!(stored.contains(&vtxo1.id()));
	assert!(stored.contains(&vtxo2.id()));
}

/// A mailbox page never splits a batch post: the limit counts checkpoints, so
/// a batch stored under one checkpoint is returned whole even at limit 1.
#[tokio::test]
async fn mailbox_page_returns_whole_batch() {
	let mut ctx = TestContext::new_minimal("postgresd/mailbox_page_returns_whole_batch").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();

	let vtxo1 = VTXO_VECTORS.board_vtxo.clone();
	let vtxo2 = VTXO_VECTORS.round1_vtxo.clone();
	db.write(async |t| t.upsert_vtxos(&[
		ServerVtxo::from(vtxo1.clone()),
		ServerVtxo::from(vtxo2.clone()),
	]).await).await.unwrap();

	db.write(async |t| t.store_vtxo_ids_in_mailbox(MailboxType::RecoveryVtxoId, mailbox_id.clone(), &[vtxo1.id(), vtxo2.id()]).await).await.unwrap()
		.expect("should return a checkpoint");

	// A page at limit 1 carries the whole two-id batch.
	let page = db.read(async |t| t.get_mailbox_messages(mailbox_id.clone(), 0, 1).await).await.unwrap();
	assert_eq!(page.len(), 1);
	let ids = match &page[0].payload {
		MailboxPayload::RecoveryVtxoIds { vtxo_ids } => vtxo_ids.clone(),
		other => panic!("expected RecoveryVtxoIds payload, got {:?}", other),
	};
	assert_eq!(ids.len(), 2);
	assert!(ids.contains(&vtxo1.id()));
	assert!(ids.contains(&vtxo2.id()));
}

#[tokio::test]
async fn vtxo_pool() {
	use futures::TryStreamExt;

	let mut ctx = TestContext::new_minimal("postgresd/vtxo_pool").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo1 = PoolVtxo::new(VTXO_VECTORS.board_vtxo.clone());
	let vtxo2 = PoolVtxo::new(VTXO_VECTORS.round1_vtxo.clone());

	// vtxo_pool has a FK on vtxo_id → insert into vtxo table first
	db.write(async |t| t.upsert_vtxos(&[
		ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone()),
		ServerVtxo::from(VTXO_VECTORS.round1_vtxo.clone()),
	]).await).await.unwrap();

	// Load from empty pool
	let pool: Vec<_> = db.load_vtxopool().await.unwrap().try_collect().await.unwrap();
	assert!(pool.is_empty());

	// Store vtxo1 individually, vtxo2 in bulk
	db.write(async |t| t.store_vtxopool_vtxo(&vtxo1).await).await.unwrap();
	db.write(async |t| t.store_vtxopool_vtxos(&[vtxo2.clone()]).await).await.unwrap();

	// Get by ids
	let got = db.read(async |t| t.get_pool_vtxos_by_ids(&[vtxo1.id(), vtxo2.id()]).await).await.unwrap();
	assert_eq!(got.len(), 2);

	// Load pool: 2 unspent vtxos
	let pool: Vec<_> = db.load_vtxopool().await.unwrap().try_collect().await.unwrap();
	assert_eq!(pool.len(), 2);

	// Mark vtxo1 as spent
	db.write(async |t| t.mark_vtxopool_vtxos_spent([vtxo1.id()]).await).await.unwrap();

	// Load pool: only vtxo2 remains unspent
	let pool: Vec<_> = db.load_vtxopool().await.unwrap().try_collect().await.unwrap();
	assert_eq!(pool.len(), 1);
	assert_eq!(pool[0].id(), vtxo2.id());

	// Get by ids skips spent vtxos
	let got = db.read(async |t| t.get_pool_vtxos_by_ids(&[vtxo1.id(), vtxo2.id()]).await).await.unwrap();
	assert_eq!(got.len(), 1);
	assert_eq!(got[0].id(), vtxo2.id());
}

#[tokio::test]
async fn watchman_frontier() {
	let mut ctx = TestContext::new_minimal("postgresd/watchman_frontier").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Store the vtxo row that the frontier columns hang off of
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	// Also store the funding virtual transaction that watchman queries for
	let funding_txid = vtxo.point().txid;
	db.write(async |t| t.execute_vtxo_tree_update(VtxoTreeUpdate::new().upsert_unsigned_funding_tx(funding_txid)).await).await.unwrap();

	// Frontier starts empty
	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	assert!(frontier.is_empty());

	// Add vtxo to frontier
	db.write(async |t| t.add_vtxo_to_frontier(vtxo.id()).await).await.unwrap();

	// Frontier has one unconfirmed entry
	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	assert_eq!(frontier.len(), 1);
	let (confirmed_height, _) = frontier[&vtxo.id()];
	assert!(confirmed_height.is_none(), "not yet confirmed");

	// get_unfrontiered_funding_txids returns empty (vtxo is now frontiered)
	let unfrontiered = db.read(async |t| t.get_unfrontiered_funding_txids().await).await.unwrap();
	assert!(unfrontiered.is_empty(), "all vtxos should be frontiered now");

	// Register confirmation at height 100
	db.write(async |t| t.register_vtxo_confirmation(vtxo.id(), BlockHeight::new(100)).await).await.unwrap();

	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	let (confirmed_height, _) = frontier[&vtxo.id()];
	assert_eq!(confirmed_height, Some(BlockHeight::new(100)));

	// Register a spend at height 101
	let spend_tx = Transaction {
		version: bitcoin::transaction::Version::non_standard(77),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let spend_txid = spend_tx.compute_txid();
	db.write(async |t| t.register_vtxo_spend(vtxo.id(), BlockHeight::new(101), spend_txid).await).await.unwrap();

	// Spent vtxos do not appear in frontier
	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	assert!(frontier.is_empty(), "spent vtxo should not appear in frontier");
}

#[tokio::test]
async fn watchman_frontier_spend_of_late_row() {
	let mut ctx = TestContext::new_minimal("postgresd/watchman_frontier_spend_of_late_row").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let settler = Arc::new(HtlcSettler::start(db.clone(), RuntimeManager::new(), Duration::from_secs(60)));
	let listener = FrontierChainListener::new(db.clone(), settler);

	// a row whose transaction started 5 minutes before it committed
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();
	db.write(async |t| t.add_vtxo_to_frontier(vtxo.id()).await).await.unwrap();
	let db_client = ctx.postgres_manager().database_client(Some(&ctx.test_name)).await;
	db_client.execute(
		"UPDATE vtxo SET frontier_at = NOW() - INTERVAL '5 minutes', updated_at = NOW() WHERE vtxo_id = $1",
		&[&vtxo.id().to_string()],
	).await.unwrap();

	let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
	block.txdata.push(Transaction {
		version: bitcoin::transaction::Version::TWO,
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![bitcoin::TxIn { previous_output: vtxo.point(), ..Default::default() }],
		output: vec![],
	});
	let block_ref = BlockRef { height: BlockHeight::new(1), hash: block.block_hash() };
	listener.on_block_added(&BlockData { block_ref, block }).await.unwrap();

	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	assert!(frontier.is_empty(), "the spend leaves the frontier");
}

#[tokio::test]
async fn watchman_reorg() {
	let mut ctx = TestContext::new_minimal("postgresd/watchman_reorg").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();
	db.write(async |t| t.add_vtxo_to_frontier(vtxo.id()).await).await.unwrap();
	db.write(async |t| t.register_vtxo_confirmation(vtxo.id(), BlockHeight::new(100)).await).await.unwrap();

	// Verify confirmed
	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	assert_eq!(frontier[&vtxo.id()].0, Some(BlockHeight::new(100)));

	// Reorg at height 99 – confirmation at 100 should be cleared
	db.write(async |t| t.reorg_frontier(BlockHeight::new(99)).await).await.unwrap();

	let frontier = db.read(async |t| t.get_frontier().await).await.unwrap();
	assert!(frontier[&vtxo.id()].0.is_none(), "confirmation cleared after reorg");
}

#[tokio::test]
async fn watchman_get_vtxos_by_txid() {
	let mut ctx = TestContext::new_minimal("postgresd/watchman_vtxos_by_txid").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	let vtxo_txid = vtxo.point().txid;
	let vtxos = db.read(async |t| t.get_vtxos_by_txid(vtxo_txid).await).await.unwrap();
	assert_eq!(vtxos.len(), 1);
	assert_eq!(vtxos[0].0.id(), vtxo.id());
	assert_eq!(vtxos[0].1, None, "no spend recorded yet");
	assert_eq!(vtxos[0].2, None, "no spend recorded yet");

	// A recorded spend comes back with the vtxo
	let spent_txid = Txid::from_byte_array([7; 32]);
	db.write(async |t| t.register_vtxo_spend(vtxo.id(), 105.into(), spent_txid).await).await.unwrap();
	let vtxos = db.read(async |t| t.get_vtxos_by_txid(vtxo_txid).await).await.unwrap();
	assert_eq!(vtxos.len(), 1);
	assert_eq!(vtxos[0].1, Some(105.into()));
	assert_eq!(vtxos[0].2, Some(spent_txid));

	// Non-existent txid returns empty
	let other_tx = Transaction {
		version: bitcoin::transaction::Version::non_standard(99),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let other_txid = other_tx.compute_txid();
	let vtxos = db.read(async |t| t.get_vtxos_by_txid(other_txid).await).await.unwrap();
	assert!(vtxos.is_empty());
}

#[tokio::test]
async fn watchman_unfrontiered_funding_txids() {
	let mut ctx = TestContext::new_minimal("postgresd/watchman_unfrontiered").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// No vtxos → no unfrontiered txids
	let unfrontiered = db.read(async |t| t.get_unfrontiered_funding_txids().await).await.unwrap();
	assert!(unfrontiered.is_empty());

	// Insert vtxo + its funding virtual_transaction (is_funding = true)
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();
	let funding_txid = vtxo.point().txid;
	db.write(async |t| t.execute_vtxo_tree_update(VtxoTreeUpdate::new().upsert_unsigned_funding_tx(funding_txid)).await).await.unwrap();

	// Now funding_txid is unfrontiered
	let unfrontiered = db.read(async |t| t.get_unfrontiered_funding_txids().await).await.unwrap();
	assert!(unfrontiered.contains(&funding_txid));

	// After adding to frontier it disappears from unfrontiered
	db.write(async |t| t.add_vtxo_to_frontier(vtxo.id()).await).await.unwrap();
	let unfrontiered = db.read(async |t| t.get_unfrontiered_funding_txids().await).await.unwrap();
	assert!(unfrontiered.is_empty());
}

#[tokio::test]
async fn round_queries_empty() {
	let mut ctx = TestContext::new_minimal("postgresd/round_queries_empty").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let tx = Transaction {
		version: bitcoin::transaction::Version::non_standard(1),
		lock_time: bitcoin::absolute::LockTime::ZERO,
		input: vec![],
		output: vec![],
	};
	let txid = tx.compute_txid();
	let round_id = RoundId::from(txid);

	// No rounds yet
	assert!(!db.read(async |t| t.is_round_tx(txid).await).await.unwrap(), "no rounds yet");
	assert!(db.read(async |t| t.get_round(round_id).await).await.unwrap().is_none());
	assert!(db.read(async |t| t.get_last_round_id().await).await.unwrap().is_none());
	assert!(db.read(async |t| t.get_expired_round_ids(BlockHeight::MAX).await).await.unwrap().is_empty());
}

#[tokio::test]
async fn round_participation() {
	let mut ctx = TestContext::new_minimal("postgresd/round_participation").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Insert a vtxo to use as an input
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	let unlock_preimage: UnlockPreimage = [1u8; 32];

	let output = StoredRoundOutput {
		vtxo_request: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(VTXO_VECTORS.board_vtxo.user_pubkey().unwrap()),
			amount: bitcoin::Amount::from_sat(1000),
		},
		unblinded_mailbox_id: None,
	};

	// No participations yet
	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(0)).await).await.unwrap();
	assert!(pending.is_empty());

	// Store a participation
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), unlock_preimage, &[vtxo.id()], std::iter::once(&output), None,
		Some("bark/0.8.1"),
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	// One pending participation
	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(0)).await).await.unwrap();
	assert_eq!(pending.len(), 1);

	let unlock_hash = UnlockHash::hash(&unlock_preimage);
	let part = db.read(async |t| t.get_round_participation_by_unlock_hash(unlock_hash).await).await.unwrap()
		.expect("participation should exist");
	assert_eq!(part.inputs.len(), 1);
	assert_eq!(part.inputs[0].vtxo_id, vtxo.id());
	assert_eq!(part.outputs.len(), 1);
	assert_eq!(part.scheduled_height, None);
	// The full user agent, not the bucketed name telemetry reports.
	assert_eq!(part.user_agent.as_deref(), Some("bark/0.8.1"));

	// Remove it
	let removed = db.write(async |t| t.remove_round_participation(unlock_hash).await).await.unwrap();
	assert!(removed, "should have removed one participation");

	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(0)).await).await.unwrap();
	assert!(pending.is_empty(), "participation removed");

	// Removing again returns false
	let removed_again = db.write(async |t| t.remove_round_participation(unlock_hash).await).await.unwrap();
	assert!(!removed_again, "nothing to remove the second time");

	// a scheduled participation only becomes pending at its height
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), unlock_preimage, &[vtxo.id()], std::iter::once(&output),
		Some(BlockHeight::new(100)), None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(99)).await).await.unwrap();
	assert!(pending.is_empty(), "not due before the scheduled height");

	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(100)).await).await.unwrap();
	assert_eq!(pending.len(), 1, "due once the scheduled height is reached");
	assert_eq!(pending[0].scheduled_height, Some(BlockHeight::new(100)));
	assert_eq!(pending[0].user_agent, None, "no user agent was sent");

	// a height that doesn't fit the column is refused, not stored wrapped negative
	let too_high: UnlockPreimage = [3u8; 32];
	let err = db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), too_high, &[vtxo.id()], std::iter::once(&output),
		Some(BlockHeight::new(u32::MAX)), None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap_err();
	assert!(format!("{:#}", err).contains("out of range"), "{:#}", err);
	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(100)).await).await.unwrap();
	assert_eq!(pending.len(), 1, "the refused request changed nothing");
	assert_eq!(pending[0].scheduled_height, Some(BlockHeight::new(100)));
}

#[tokio::test]
async fn round_participation_supersedes_on_same_input() {
	let mut ctx = TestContext::new_minimal("postgresd/round_participation_supersedes_on_same_input").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	let output = StoredRoundOutput {
		vtxo_request: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(VTXO_VECTORS.board_vtxo.user_pubkey().unwrap()),
			amount: bitcoin::Amount::from_sat(1000),
		},
		unblinded_mailbox_id: None,
	};

	// First (old) delegated refresh on the vtxo.
	let old_preimage: UnlockPreimage = [1u8; 32];
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), old_preimage, &[vtxo.id()], std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();
	let old_hash = UnlockHash::hash(&old_preimage);

	// A new request for the same vtxo supersedes the old one.
	let new_preimage: UnlockPreimage = [2u8; 32];
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), new_preimage, &[vtxo.id()], std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();
	let new_hash = UnlockHash::hash(&new_preimage);

	// Only the new participation remains pending; the old one was dropped.
	let pending = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(0)).await).await.unwrap();
	assert_eq!(pending.len(), 1, "old delegated refresh should have been dropped");
	assert_eq!(pending[0].unlock_hash, new_hash);

	assert!(
		db.read(async |t| t.get_round_participation_by_unlock_hash(old_hash).await).await.unwrap().is_none(),
		"old participation should be gone",
	);
	assert!(
		db.read(async |t| t.get_round_participation_by_unlock_hash(new_hash).await).await.unwrap().is_some(),
		"new participation should be present",
	);
}

#[tokio::test]
async fn round_participation_forfeited_at() {
	let mut ctx = TestContext::new_minimal("postgresd/round_part_forfeited_at").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	let unlock_preimage: UnlockPreimage = [2u8; 32];
	let unlock_hash = UnlockHash::hash(&unlock_preimage);

	let output = StoredRoundOutput {
		vtxo_request: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(VTXO_VECTORS.board_vtxo.user_pubkey().unwrap()),
			amount: bitcoin::Amount::from_sat(1000),
		},
		unblinded_mailbox_id: None,
	};

	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), unlock_preimage, &[vtxo.id()], std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	// newly created participation is not forfeited
	let part = db.read(async |t| t.get_round_participation_by_unlock_hash(unlock_hash).await).await.unwrap()
		.expect("participation should exist");
	assert!(part.forfeited_at.is_none(), "new participation should not be forfeited");

	// mark it as forfeited
	db.write(async |t| t.mark_participation_forfeited(unlock_hash).await).await.unwrap();

	// now it should be forfeited and carry a timestamp
	let part = db.read(async |t| t.get_round_participation_by_unlock_hash(unlock_hash).await).await.unwrap()
		.expect("participation should exist");
	let first_forfeited_at = part.forfeited_at.expect("participation should be marked as forfeited");

	// marking again preserves the original timestamp
	db.write(async |t| t.mark_participation_forfeited(unlock_hash).await).await.unwrap();
	let part = db.read(async |t| t.get_round_participation_by_unlock_hash(unlock_hash).await).await.unwrap()
		.expect("participation should exist");
	assert_eq!(part.forfeited_at, Some(first_forfeited_at),
		"re-marking should preserve the original forfeited_at timestamp");
}

/// `set_forfeit_transactions` must be idempotent under retry.
///
/// The server calls `set_forfeit_transactions` from `register_vtxo_forfeit`
/// while a user is submitting signed forfeit txs for a round. If the round
/// coordinator bails between the db write and the user's ack, the user will
/// resubmit the same forfeit tx and the server will call this query again
/// with identical arguments. Re-running it must not fail and must not change
/// the persisted state.
///
/// Internally the function runs two UPDATEs in one db transaction:
///   1. `round_part_input.signed_forfeit_tx` — set to the serialized tx
///   2. `vtxo.oor_spent_txid`                — set to the forfeit txid
/// Both UPDATEs target the same row a second time around with the same
/// values, so idempotency reduces to "neither UPDATE raises and neither
/// changes the observable row contents".
#[tokio::test]
async fn set_forfeit_transactions_is_idempotent() {
	let mut ctx = TestContext::new_minimal("postgresd/set_forfeit_transactions_idempotent").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// We will create a few vtxos, all pubkey policy: htlc vtxos are
	// refused as round inputs
	let input_vtxos = [
		ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone()),
		ServerVtxo::from(VTXO_VECTORS.round1_vtxo.clone()),
		ServerVtxo::from(VTXO_VECTORS.arkoor2_vtxo.clone()),
	];

	let input_vtxo_ids = input_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>();

	db.write(async |t| t.upsert_vtxos(input_vtxos.clone()).await).await.unwrap();


	// We will create a round participation that spends all three vtxos.
	let unlock_preimage: UnlockPreimage = [7u8; 32];
	let unlock_hash = UnlockHash::hash(&unlock_preimage);

	let output = StoredRoundOutput {
		vtxo_request: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(VTXO_VECTORS.board_vtxo.user_pubkey().unwrap()),
			amount: bitcoin::Amount::from_sat(1000),
		},
		unblinded_mailbox_id: None,
	};
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), unlock_preimage, &input_vtxo_ids, std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	// `set_forfeit_transactions` has two preconditions that `finish_round`
	// would normally have established:
	//   1. the participation is attached to a finalized round
	//      (join filters on `round_part.round_id IS NOT NULL`);
	//   2. each input vtxo is in `spend_state='spent'` with `spent_in_round`
	//      set (state guard on the vtxo-side UPDATE, matching
	//      `do_round_forfeit_updates` in tree.rs).
	// We reproduce just that state with raw SQL: insert a stub round,
	// point the participation at its funding txid, flip the input vtxos
	// to spent. The test stays scoped to the query under test instead
	// of dragging in a full round finalization.
	// Note: `round_participation.round_id` is a TEXT column holding the
	// funding txid, not the numeric `round.id`.
	let funding_txid = dummy_tx(42).compute_txid();
	let vtxo_id_strs: Vec<String> = input_vtxo_ids.iter().map(|id| id.to_string()).collect();
	db.write(async |t| {
		let row = t.query_one(
			"INSERT INTO round (seq, funding_txid, funding_tx, signed_tree, expiry, created_at)
			VALUES (0, $1, '\\x00', '\\x00', 1000, NOW())
			RETURNING id",
			&[&funding_txid.to_string()],
		).await.unwrap();
		let round_pk: i64 = row.get("id");
		t.execute(
			"UPDATE round_participation SET round_id = $1 WHERE unlock_hash = $2",
			&[&funding_txid.to_string(), &unlock_hash.to_string()],
		).await.unwrap();
		t.execute(
			"UPDATE vtxo SET spend_state = 'spent', spent_in_round = $1, updated_at = NOW()
			 WHERE vtxo_id = ANY($2::text[])",
			&[&round_pk, &vtxo_id_strs],
		).await.unwrap();
		Ok(())
	}).await.unwrap();

	// Build one distinct forfeit tx per input. Using distinct txs lets us
	// check that each vtxo row ends up with its own oor_spent_txid and not
	// some other input's — i.e. that the batched UNNEST join pairs vtxo_ids
	// and forfeit txs by position.
	let forfeit_txs = [dummy_tx(100), dummy_tx(101), dummy_tx(102)];
	let forfeit_txids = forfeit_txs.iter().map(|t| t.compute_txid()).collect::<Vec<_>>();

	// First call: batch-forfeit all inputs in one db transaction.
	db.write(async |t| t.set_forfeit_transactions(unlock_hash, &input_vtxo_ids, &forfeit_txs, &forfeit_txids).await).await
		.expect("first call should succeed");

	// Helper: read back the state and assert both the input-side and
	// vtxo-side rows have the expected values for every input.
	let assert_all_forfeited = || async {
		let part = db.read(async |t| t.get_round_participation_by_unlock_hash(unlock_hash).await).await.unwrap()
			.expect("participation should exist");
		assert_eq!(part.inputs.len(), input_vtxos.len());

		for (vtxo, expected_ff_txid) in input_vtxos.iter().zip(forfeit_txids.iter()) {
			let input = part.inputs.iter().find(|i| i.vtxo_id == vtxo.id())
				.expect("input row should exist for each vtxo");
			let stored = input.signed_forfeit_tx.as_ref()
				.expect("forfeit tx should be stored");
			assert_eq!(stored.compute_txid(), *expected_ff_txid,
				"input row should carry the forfeit tx it was given");

			let state = db.read(async |t| t.get_user_vtxo_by_id(vtxo.id()).await).await.expect("vtxo exists");
			assert_eq!(state.oor_spent_txid, Some(*expected_ff_txid),
				"vtxo row should carry the forfeit txid it was given");
		}
	};

	assert_all_forfeited().await;

	// Second call: replay the exact same batch. Each UPDATE rewrites the same
	// rows with the same values, so the rows_affected guards still hold and
	// the observable state must be unchanged. This is the idempotency
	// property that lets a client safely retry after a transient failure.
	db.write(async |t| t.set_forfeit_transactions(unlock_hash, &input_vtxo_ids, &forfeit_txs, &forfeit_txids).await).await
		.expect("repeat call with same args should succeed");

	assert_all_forfeited().await;

	// Third call: retry with *different* forfeit txs for the same vtxos. The
	// vtxo-side guard's `oor_spent_txid IS NULL OR = u.txid` predicate must
	// reject the conflict instead of silently overwriting. The db.write
	// transaction rolls back on the error, so the original forfeit txids
	// must remain in place.
	let conflicting_txs = [dummy_tx(200), dummy_tx(201), dummy_tx(202)];
	let conflicting_txids = conflicting_txs.iter().map(|t| t.compute_txid()).collect::<Vec<_>>();
	let err = db.write(async |t| {
		t.set_forfeit_transactions(unlock_hash, &input_vtxo_ids, &conflicting_txs, &conflicting_txids).await
	}).await.unwrap_err();
	let err_chain = format!("{:#}", err);
	assert!(
		err_chain.contains("vtxo not round-spent or already forfeited differently"),
		"expected state-guard diagnostic, got: {}", err_chain,
	);

	assert_all_forfeited().await;
}

/// `set_forfeit_transactions` must reject vtxos that have not been
/// transitioned to `spend_state = 'spent'` with `spent_in_round` set.
///
/// In the real flow `finish_round` runs `do_round_spend_updates` before any
/// participant submits a forfeit, so the state guard inside
/// `set_forfeit_transactions` is always satisfied. This test exercises the
/// negative path: we wire up a participation with a round_id but leave the
/// input vtxos in their default `spendable` state, then expect the call to
/// fail with the diagnostic that names the offending vtxo.
#[tokio::test]
async fn set_forfeit_transactions_rejects_non_round_spent_vtxo() {
	let mut ctx = TestContext::new_minimal("postgresd/set_forfeit_transactions_rejects").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	let unlock_preimage: UnlockPreimage = [9u8; 32];
	let unlock_hash = UnlockHash::hash(&unlock_preimage);

	let output = StoredRoundOutput {
		vtxo_request: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(VTXO_VECTORS.board_vtxo.user_pubkey().unwrap()),
			amount: bitcoin::Amount::from_sat(1000),
		},
		unblinded_mailbox_id: None,
	};
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), unlock_preimage, &[vtxo.id()], std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	// Attach the participation to a round, but deliberately skip the
	// `vtxo.spend_state = 'spent'` / `spent_in_round` transition that
	// `finish_round` would normally have done.
	let funding_txid = dummy_tx(43).compute_txid();
	db.write(async |t| {
		t.execute(
			"INSERT INTO round (seq, funding_txid, funding_tx, signed_tree, expiry, created_at)
			VALUES (0, $1, '\\x00', '\\x00', 1000, NOW())",
			&[&funding_txid.to_string()],
		).await.unwrap();
		t.execute(
			"UPDATE round_participation SET round_id = $1 WHERE unlock_hash = $2",
			&[&funding_txid.to_string(), &unlock_hash.to_string()],
		).await.unwrap();
		Ok(())
	}).await.unwrap();

	let forfeit_tx = dummy_tx(200);
	let forfeit_txid = forfeit_tx.compute_txid();

	let err = db.write(async |t| {
		t.set_forfeit_transactions(unlock_hash, &[vtxo.id()], &[forfeit_tx], &[forfeit_txid]).await
	}).await.unwrap_err();
	let err_chain = format!("{:#}", err);
	assert!(
		err_chain.contains("vtxo not round-spent or already forfeited differently"),
		"expected state-guard diagnostic, got: {}", err_chain,
	);
	assert!(
		err_chain.contains(&vtxo.id().to_string()),
		"diagnostic should name the offending vtxo, got: {}", err_chain,
	);

	// The vtxo row must be untouched by the failed call.
	let state = db.read(async |t| t.get_user_vtxo_by_id(vtxo.id()).await).await.expect("vtxo exists");
	assert!(state.oor_spent_txid.is_none(), "failed call must not write oor_spent_txid");
}

#[tokio::test]
async fn round_participation_same_vtxo_multiple_pending() {
	let mut ctx = TestContext::new_minimal("postgresd/round_part_double_spend").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	let preimage1: UnlockPreimage = [1u8; 32];
	let preimage2: UnlockPreimage = [2u8; 32];

	let output = StoredRoundOutput {
		vtxo_request: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(VTXO_VECTORS.board_vtxo.user_pubkey().unwrap()),
			amount: bitcoin::Amount::from_sat(1000),
		},
		unblinded_mailbox_id: None,
	};

	// First participation succeeds
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), preimage1, &[vtxo.id()], std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	// Second participation with same vtxo as input should remove the first participation
	db.write(async |t| t.try_store_round_participation(
		BlockHeight::new(0), preimage2, &[vtxo.id()], std::iter::once(&output), None, None,
		&CosignerStrategy::Unrestricted,
	).await).await.unwrap();

	// Only the second participation should be stored as pending
	let [pending] = db.read(async |t| t.get_all_pending_round_participations(BlockHeight::new(0)).await).await.unwrap()
		.try_into().expect("Should have exactly one pending participation");
	assert_eq!(pending.unlock_preimage, Secret::from(preimage2));
	let [input] = pending.inputs.try_into().expect("Should have exactly one input");
	assert_eq!(input.vtxo_id, vtxo.id(), "The input vtxo should be the same as the one in the second participation");
}

const DUMMY_PUBKEY: &str = "038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354";
const BOLT11_INVOICE: &str = "lnbcrt11p59rr6msp534kz2tahyrxl0rndcjrt8qpqvd0dynxxwfd28ea74rxjuj0tphfspp5nc0gf6vamuphaf4j49qzjvz2rg3del5907vdhncn686cj5yykvfsdqqcqzzs9qyysgqgalnpu3selnlgw8n66qmdpuqdjpqak900ru52v572742wk4mags8a8nec2unls57r5j95kkxxp4lr6wy9048uzgsvdhrz7dh498va2cq4t6qh8";

#[tokio::test]
async fn lightning_payment_attempt_lifecycle() {
	use server::database::ln::LightningPaymentStatus;

	let mut ctx = TestContext::new_minimal("postgresd/lightning_payment_attempt").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11.clone());

	// No open attempts yet
	let attempts = db.read(async |t| t.get_open_lightning_payment_attempts(node_id).await).await.unwrap();
	assert!(attempts.is_empty());

	assert!(db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().is_none());

	// Start a payment
	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(2), None, &[], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();

	// One open attempt
	let attempts = db.read(async |t| t.get_open_lightning_payment_attempts(node_id).await).await.unwrap();
	assert_eq!(attempts.len(), 1);
	assert_eq!(attempts[0].amount_msat, 2000);

	let attempt = db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("should find attempt");

	// Verify attempt has correct payment hash
	assert_eq!(attempt.payment_hash.to_vec(), bolt11.payment_hash().to_byte_array().to_vec());
	assert_eq!(attempt.final_amount_msat, None);

	// Update attempt status to Submitted
	db.write(async |t| t.update_lightning_payment_attempt_status(&attempt, LightningPaymentStatus::Submitted, None).await).await.unwrap();

	// Update attempt status to Succeeded with an error message (tests the error branch)
	let refreshed = db.read(async |t| t.get_open_lightning_payment_attempts(node_id).await).await.unwrap();
	assert_eq!(refreshed.len(), 1); // Submitted is still "open"

	db.write(async |t| t.update_lightning_payment_attempt_status(&refreshed[0], LightningPaymentStatus::Succeeded, None).await).await.unwrap();

	// Succeeded attempt is no longer "open"
	let open = db.read(async |t| t.get_open_lightning_payment_attempts(node_id).await).await.unwrap();
	assert!(open.is_empty(), "succeeded attempt is closed");
}

#[tokio::test]
async fn lightning_payment_attempt_with_error() {
	use server::database::ln::LightningPaymentStatus;

	let mut ctx = TestContext::new_minimal("postgresd/lightning_payment_error").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11);

	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(1), None, &[], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();

	let attempts = db.read(async |t| t.get_open_lightning_payment_attempts(node_id).await).await.unwrap();
	assert_eq!(attempts.len(), 1);

	// Fail with an error message
	db.write(async |t| t.update_lightning_payment_attempt_status(
		&attempts[0],
		LightningPaymentStatus::Failed,
		Some("route not found"),
	).await).await.unwrap();

	// No more open attempts
	let open = db.read(async |t| t.get_open_lightning_payment_attempts(node_id).await).await.unwrap();
	assert!(open.is_empty());
}

#[tokio::test]
async fn lightning_payment_attempt_result_update() {
	use server::database::ln::LightningPaymentStatus;

	let mut ctx = TestContext::new_minimal("postgresd/lightning_payment_attempt_result").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11.clone());
	let sender_mailbox = MailboxIdentifier::from_pubkey(pubkey);

	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(1000), Some(&sender_mailbox), &[], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();

	let attempt = db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("attempt present");
	assert!(attempt.final_amount_msat.is_none());

	let updated_at = db.write(async |t| t.update_lightning_payment_attempt_result(
		&attempt, LightningPaymentStatus::Succeeded, None, Some(9999),
	).await).await.unwrap();
	assert!(updated_at.is_some(), "update should return new updated_at");

	// Verify changes persisted
	let attempt2 = db.read(async |t| t.get_latest_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("attempt still present");
	assert_eq!(attempt2.final_amount_msat, Some(9999));

	// A later attempt for the same invoice doesn't take over the finished
	// attempt's notification.
	let other_mailbox = MailboxIdentifier::from_pubkey(PublicKey::from_str(
		"02c7ef7d49b365974cd219f7036753e1544a3cdd2120eb7247dd8a94ef91cf1e49",
	).unwrap());
	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(1000), Some(&other_mailbox), &[], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();
	let mailbox = db.read(async |t| t.get_lightning_sender_mailbox_id(attempt.id).await)
		.await.unwrap();
	assert_eq!(mailbox, Some(sender_mailbox));
}

/// xpay can give up while parts are still pending. Its error is stored then,
/// without changing the status, and must survive the later update that marks
/// the attempt failed.
#[tokio::test]
async fn lightning_payment_attempt_error_survives_until_failed() {
	use server::database::ln::LightningPaymentStatus;

	let mut ctx = TestContext::new_minimal("postgresd/lightning_payment_attempt_error_survives").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11.clone());

	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(1000), None, &[], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();

	let read = async || db.read(async |t| t.get_latest_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("attempt present");

	let attempt = read().await;
	db.write(async |t| t.update_lightning_payment_attempt_status(
		&attempt, LightningPaymentStatus::Submitted, None,
	).await).await.unwrap();

	let submitted = read().await;
	let error = "Failed after 2 attempts. Then routing failed: excessive cost";
	let updated_at = db.write(async |t| t.set_lightning_payment_attempt_error(&submitted, error).await)
		.await.unwrap();
	assert!(updated_at.is_some(), "error update should return new updated_at");

	// The attempt it was read from is now stale.
	assert!(db.write(async |t| t.set_lightning_payment_attempt_error(&submitted, "stale").await)
		.await.unwrap().is_none());

	let pending = read().await;
	assert_eq!(pending.status, LightningPaymentStatus::Submitted);
	assert_eq!(pending.error.as_deref(), Some(error));

	db.write(async |t| t.update_lightning_payment_attempt_result(
		&pending, LightningPaymentStatus::Failed, None, None,
	).await).await.unwrap().expect("update applies");

	let failed = read().await;
	assert_eq!(failed.status, LightningPaymentStatus::Failed);
	assert_eq!(failed.error.as_deref(), Some(error));
}

/// A stored xpay error is cleared when the remaining parts succeed.
#[tokio::test]
async fn lightning_payment_attempt_error_cleared_on_success() {
	use server::database::ln::LightningPaymentStatus;

	let mut ctx = TestContext::new_minimal("postgresd/lightning_payment_attempt_error_cleared").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11.clone());

	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(1000), None, &[], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();

	let read = async || db.read(async |t| t.get_latest_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("attempt present");

	let attempt = read().await;
	db.write(async |t| t.update_lightning_payment_attempt_status(
		&attempt, LightningPaymentStatus::Submitted, None,
	).await).await.unwrap();

	let submitted = read().await;
	db.write(async |t| t.set_lightning_payment_attempt_error(&submitted, "routing failed").await)
		.await.unwrap().expect("error update applies");

	let pending = read().await;
	assert_eq!(pending.error.as_deref(), Some("routing failed"));

	db.write(async |t| t.update_lightning_payment_attempt_result(
		&pending, LightningPaymentStatus::Succeeded, None, Some(1_000_000),
	).await).await.unwrap().expect("update applies");

	let succeeded = read().await;
	assert_eq!(succeeded.status, LightningPaymentStatus::Succeeded);
	assert_eq!(succeeded.error, None);
}

/// `mark_htlc_send_vtxos_ln_spent` flags a linked spendable vtxo `ln-spent`,
/// including when its attempt has already reached `Succeeded`. The settlement
/// path transitions the attempt to `Succeeded` before marking its vtxos, so the
/// mark must not depend on the attempt still being open.
#[tokio::test]
async fn mark_htlc_send_vtxos_ln_spent_for_settled_attempt() {
	use server::database::ln::LightningPaymentStatus;

	let mut ctx = TestContext::new_minimal("postgresd/ln_spent_settled_attempt").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	// A spendable HTLC-send vtxo that funds the payment.
	let vtxo = ServerVtxo::from(VTXO_VECTORS.arkoor_htlc_out_vtxo.clone());
	db.write(async |t| t.upsert_vtxos([vtxo.clone()]).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11.clone());

	// Open attempt linked to the HTLC-send vtxo.
	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(2), None, &[vtxo.id()], None, BlockHeight::new(1), sat(1), Some("bark"), Duration::from_secs(60), None,
	).await).await.unwrap();

	let attempt = db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("open attempt present");

	// Settle the attempt, then mark its linked vtxos.
	db.write(async |t| t.update_lightning_payment_attempt_result(
		&attempt, LightningPaymentStatus::Succeeded, None, None,
	).await).await.unwrap().expect("attempt should have transitioned to Succeeded");

	db.write(async |t| t.mark_htlc_send_vtxos_ln_spent(attempt.payment_hash).await).await.unwrap();

	// The funding vtxo must be flagged ln-spent.
	let db_client = ctx.postgres_manager().database_client(Some(&ctx.test_name)).await;
	let row = db_client.query_one(
		"SELECT spend_state::text AS spend_state FROM vtxo WHERE vtxo_id = $1",
		&[&vtxo.id().to_string()],
	).await.unwrap();
	let spend_state: String = row.get("spend_state");
	assert_eq!(spend_state, "ln-spent",
		"HTLC-send vtxo should be ln-spent for a settled payment attempt");
}

/// `store_lightning_payment_start` must persist `block_height`, `user_fee`
/// and `user_agent`. If these break, the lightning-send fee counter stops
/// recording and the payment telemetry loses its per-integrator label.
#[tokio::test]
async fn lightning_payment_attempt_stores_protocol_fee() {
	let mut ctx = TestContext::new_minimal("postgresd/lightning_payment_attempt_stores_protocol_fee").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let invoice = Invoice::Bolt11(bolt11.clone());

	let vtxo = ServerVtxo::from(VTXO_VECTORS.arkoor_htlc_out_vtxo.clone());
	db.write(async |t| t.upsert_vtxos([vtxo.clone()]).await).await.unwrap();

	let expected_block_height = BlockHeight::new(850_000);
	let expected_user_fee = sat(1_234);
	let expected_user_agent = "bark-wasm";
	let expected_retry_for = Duration::from_secs(123);
	let expected_max_routing_fee = sat(500);
	db.write(async |t| t.store_lightning_payment_start(
		node_id, &invoice, sat(50_000), None, &[vtxo.id()],
		None, expected_block_height, expected_user_fee, Some(expected_user_agent), expected_retry_for,
		Some(expected_max_routing_fee),
	).await).await.unwrap();

	let attempt = db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("attempt present");
	assert_eq!(attempt.block_height, Some(expected_block_height),
		"block_height must round-trip through the INSERT + SELECT");
	assert_eq!(attempt.user_fee, Some(expected_user_fee),
		"user_fee must round-trip through the INSERT + SELECT");
	assert_eq!(attempt.user_agent.as_deref(), Some(expected_user_agent),
		"user_agent must round-trip through the INSERT + SELECT");
	assert_eq!(attempt.retry_for, Some(expected_retry_for),
		"retry_for must round-trip through the INSERT + SELECT");
	assert_eq!(attempt.max_routing_fee, Some(expected_max_routing_fee),
		"max_routing_fee must round-trip through the INSERT + SELECT");

	// `get_latest_payment_attempt_by_payment_hash` is the read path used by
	// the success-recording site, so verify it carries the values too.
	let latest = db.read(async |t| t.get_latest_payment_attempt_by_payment_hash(
		(&bolt11).into()
	).await).await.unwrap().expect("latest attempt present");
	assert_eq!(latest.block_height, Some(expected_block_height));
	assert_eq!(latest.user_fee, Some(expected_user_fee));
	assert_eq!(latest.user_agent.as_deref(), Some(expected_user_agent));
	assert_eq!(latest.retry_for, Some(expected_retry_for));
}

/// A new attempt on a payment hash, as `start_payment` stores it.
fn new_cln_xpay(node_id: i64, payment_hash: PaymentHash) -> NewClnXpay {
	NewClnXpay {
		lightning_node_id: node_id,
		payment_amount_msat: 2000,
		max_routing_fee_msat: Some(100),
		attempt_expiry: jiff::Timestamp::now() + Duration::from_secs(60),
		partial_msat: None,
		htlc_expiry: Some(BlockHeight::new(900)),
		label: None,
		payment_hash,
		user_fee_msat: Some(1000),
		user_agent: None,
	}
}

#[tokio::test]
async fn cln_xpay_success_ends_the_attempt() {
	let mut ctx = TestContext::new_minimal("postgresd/cln_xpay_success").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let new = new_cln_xpay(node_id, PaymentHash::from(&bolt11));

	let attempt = db.write(async |t| xpay::create_xpay(&**t, &new).await).await.unwrap();
	assert_eq!(attempt.status, ClnXpayStatus::Pending);

	let pending = db.read(async |t| xpay::get_pending_xpays(&**t, node_id).await).await.unwrap();
	assert_eq!(pending.len(), 1);
	assert_eq!(pending[0].payment_amount_msat, 2000);

	let ended = db.write(async |t| xpay::mark_xpay_success(&**t, attempt.id, Some(7)).await)
		.await.unwrap().expect("the attempt was still pending");
	assert_eq!(ended.status, ClnXpayStatus::Success);
	assert_eq!(ended.routing_fee_msat, Some(7));

	let pending = db.read(async |t| xpay::get_pending_xpays(&**t, node_id).await).await.unwrap();
	assert!(pending.is_empty(), "an ended attempt is no longer pending");
}

/// Two writers can race for the one outcome the attempt can have; the loser
/// gets `None` back.
#[tokio::test]
async fn cln_xpay_ends_only_once() {
	let mut ctx = TestContext::new_minimal("postgresd/cln_xpay_ends_once").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let new = new_cln_xpay(node_id, PaymentHash::from(&bolt11));

	let attempt = db.write(async |t| xpay::create_xpay(&**t, &new).await).await.unwrap();
	db.write(async |t| xpay::mark_xpay_fail(&**t, attempt.id, Some(203)).await)
		.await.unwrap().expect("the attempt was still pending");

	let second = db.write(async |t| xpay::mark_xpay_success(&**t, attempt.id, Some(7)).await)
		.await.unwrap();
	assert!(second.is_none(), "an attempt that has ended cannot end again");

	let stored = db.read(async |t| xpay::get_xpay_by_id(&**t, attempt.id).await)
		.await.unwrap().expect("the attempt is stored");
	assert_eq!(stored.status, ClnXpayStatus::Fail);
	assert_eq!(stored.error_code, Some(203));
}

/// One payment hash carries at most one unconcluded attempt.
#[tokio::test]
async fn one_pending_xpay_per_payment_hash() {
	let mut ctx = TestContext::new_minimal("postgresd/one_pending_xpay").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let new = new_cln_xpay(node_id, PaymentHash::from(&bolt11));

	let attempt = db.write(async |t| xpay::create_xpay(&**t, &new).await).await.unwrap();
	db.write(async |t| xpay::create_xpay(&**t, &new).await).await
		.expect_err("a second pending attempt on the same hash is refused");

	db.write(async |t| xpay::mark_xpay_fail(&**t, attempt.id, None).await)
		.await.unwrap().expect("the attempt was still pending");
	db.write(async |t| xpay::create_xpay(&**t, &new).await).await
		.expect("the payment can be attempted again once the first attempt ended");
}

/// The payment handler only knows the payment hash of the attempt it ends, and
/// the pending attempt on a hash is unique, so the hash is enough to end it.
#[tokio::test]
async fn end_pending_xpay_by_payment_hash() {
	let mut ctx = TestContext::new_minimal("postgresd/end_pending_xpay_by_hash").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let payment_hash = Preimage::random().compute_payment_hash();

	// Nothing pending yet: the payment predates the table or already ended.
	let none = db.write(async |t| xpay::end_pending_xpay_by_payment_hash(
		&**t, payment_hash, ClnXpayOutcome::Fail { error_code: None },
	).await).await.unwrap();
	assert!(none.is_none());

	let new = new_cln_xpay(node_id, payment_hash);
	let attempt = db.write(async |t| xpay::create_xpay(&**t, &new).await).await.unwrap();

	let ended = db.write(async |t| xpay::end_pending_xpay_by_payment_hash(
		&**t, payment_hash, ClnXpayOutcome::Success { routing_fee_msat: Some(-5) },
	).await).await.unwrap().expect("the attempt was pending");
	assert_eq!(ended.id, attempt.id);
	assert_eq!(ended.status, ClnXpayStatus::Success);
	assert_eq!(ended.routing_fee_msat, Some(-5), "a subsidized payment keeps its sign");

	let again = db.write(async |t| xpay::end_pending_xpay_by_payment_hash(
		&**t, payment_hash, ClnXpayOutcome::Fail { error_code: None },
	).await).await.unwrap();
	assert!(again.is_none(), "an ended attempt is not pending any more");

	let all = db.read(async |t| xpay::get_xpays_by_payment_hash(&**t, payment_hash).await)
		.await.unwrap();
	assert_eq!(all.len(), 1);
	assert_eq!(all[0].status, ClnXpayStatus::Success);
}

/// The initiating client is stored on the attempt so that a reader off the
/// initiating RPC task can still tell which client made the payment.
#[tokio::test]
async fn cln_xpay_stores_the_user_agent() {
	let mut ctx = TestContext::new_minimal("postgresd/cln_xpay_user_agent").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	let mut new = new_cln_xpay(node_id, PaymentHash::from(&bolt11));
	new.user_agent = Some("bark-wasm/0.7.1".into());

	let attempt = db.write(async |t| xpay::create_xpay(&**t, &new).await).await.unwrap();
	assert_eq!(attempt.user_agent.as_deref(), Some("bark-wasm/0.7.1"));

	let stored = db.read(async |t| xpay::get_xpay_by_id(&**t, attempt.id).await)
		.await.unwrap().expect("the attempt is stored");
	assert_eq!(stored.user_agent.as_deref(), Some("bark-wasm/0.7.1"));
}

/// A hold invoice as `generate_invoice` stores it.
fn new_cln_hold(node_id: i64, payment_hash: PaymentHash) -> NewClnHold {
	NewClnHold {
		lightning_node_id: node_id,
		invoice: BOLT11_INVOICE.into(),
		payment_hash,
		requested_amount_msat: 3000,
		min_final_cltv_delta: BlockDelta::new(40),
		expires_at: jiff::Timestamp::now() + Duration::from_secs(3600),
	}
}

/// The plugin's states, as we mirror them: unpaid, then accepted, then paid,
/// which is final. A paid invoice records what was held, not what was asked.
#[tokio::test]
async fn cln_hold_lifecycle() {
	let mut ctx = TestContext::new_minimal("postgresd/cln_hold_lifecycle").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let payment_hash = Preimage::random().compute_payment_hash();
	let hold = db.write(async |t| hold::create_hold(&**t, &new_cln_hold(node_id, payment_hash)).await)
		.await.unwrap();
	assert_eq!(hold.status, ClnHoldStatus::Unpaid);
	assert_eq!(hold.min_final_cltv_delta, BlockDelta::new(40));

	let open = db.read(async |t| hold::get_open_hold_by_payment_hash(&**t, node_id, payment_hash).await)
		.await.unwrap().expect("the invoice is open");
	assert_eq!(open.id, hold.id);

	// The node holds HTLCs: the row carries their sum and deadline.
	let accepted = db.write(async |t|
		hold::mark_hold_accepted(&**t, hold.id, 3500, BlockHeight::new(200)).await
	).await.unwrap().expect("the invoice was unpaid");
	assert_eq!(accepted.status, ClnHoldStatus::Accepted);
	assert_eq!(accepted.accepted_amount_msat, Some(3500));
	assert_eq!(accepted.lowest_incoming_htlc_expiry, Some(BlockHeight::new(200)));
	assert!(accepted.accepted_at.is_some());

	let again = db.write(async |t|
		hold::mark_hold_accepted(&**t, hold.id, 3500, BlockHeight::new(200)).await
	).await.unwrap();
	assert!(again.is_none(), "an accepted invoice is not accepted twice");

	let paid = db.write(async |t| hold::mark_hold_settled(&**t, hold.id, 3000).await)
		.await.unwrap().expect("the invoice was open");
	assert_eq!(paid.status, ClnHoldStatus::Paid);
	assert_eq!(paid.paid_amount_msat, Some(3500), "the payer overpaid");
	assert!(paid.paid_at.is_some());
	assert_eq!(paid.lowest_incoming_htlc_expiry, Some(BlockHeight::new(200)),
		"a paid invoice keeps the deadline it was settled against");

	let cancelled = db.write(async |t| hold::mark_hold_cancelled(&**t, hold.id).await)
		.await.unwrap();
	assert!(cancelled.is_none(), "a paid invoice cannot be cancelled");

	let open = db.read(async |t| hold::get_open_holds(&**t, node_id).await).await.unwrap();
	assert!(open.is_empty(), "a paid invoice is not open");
	let open = db.read(async |t| hold::get_open_hold_by_payment_hash(&**t, node_id, payment_hash).await)
		.await.unwrap();
	assert!(open.is_none());

	// Settled without our having seen it accepted: the invoice amount stands in.
	let payment_hash = Preimage::random().compute_payment_hash();
	let hold = db.write(async |t| hold::create_hold(&**t, &new_cln_hold(node_id, payment_hash)).await)
		.await.unwrap();
	let paid = db.write(async |t| hold::mark_hold_settled(&**t, hold.id, 3000).await)
		.await.unwrap().expect("the invoice was open");
	assert_eq!(paid.paid_amount_msat, Some(3000));
}

/// Cancelling is final: the writers racing to end an invoice get the row once.
#[tokio::test]
async fn cln_hold_cancel_recorded_once() {
	let mut ctx = TestContext::new_minimal("postgresd/cln_hold_cancel_once").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let payment_hash = Preimage::random().compute_payment_hash();
	let hold = db.write(async |t| hold::create_hold(&**t, &new_cln_hold(node_id, payment_hash)).await)
		.await.unwrap();

	let cancelled = db.write(async |t| hold::mark_hold_cancelled(&**t, hold.id).await)
		.await.unwrap().expect("the invoice was open");
	assert_eq!(cancelled.status, ClnHoldStatus::Cancelled);
	assert!(cancelled.cancelled_at.is_some());

	let again = db.write(async |t| hold::mark_hold_cancelled(&**t, hold.id).await)
		.await.unwrap();
	assert!(again.is_none(), "a cancelled invoice is not cancelled twice");
	let settled = db.write(async |t| hold::mark_hold_settled(&**t, hold.id, 3000).await)
		.await.unwrap();
	assert!(settled.is_none(), "a cancelled invoice cannot be settled");

	let all = db.read(async |t| hold::get_holds_by_payment_hash(&**t, payment_hash).await)
		.await.unwrap();
	assert_eq!(all.len(), 1);
	assert_eq!(all[0].status, ClnHoldStatus::Cancelled);
}

/// Insert a legacy subscription row directly, as an upgraded server finds them.
async fn seed_htlc_subscription(
	db: &Db,
	node_id: i64,
	payment_hash: PaymentHash,
	status: &str,
	lowest_incoming_htlc_expiry: Option<i64>,
) -> i64 {
	db.write(async |t| {
		let row = t.query_one("
			INSERT INTO lightning_htlc_subscription (
				lightning_node_id, status, lowest_incoming_htlc_expiry, accepted_at,
				payment_hash, invoice, final_amount_msat, created_at, updated_at
			) VALUES (
				$1, $2::text::lightning_htlc_subscription_status, $3,
				CASE WHEN $3::bigint IS NULL THEN NULL ELSE NOW() END,
				$4, $5, 3000, NOW(), NOW()
			)
			RETURNING id
		", &[
			&node_id, &status, &lowest_incoming_htlc_expiry,
			&payment_hash.to_string(), &BOLT11_INVOICE,
		]).await?;
		Ok(row.get::<_, i64>("id"))
	}).await.unwrap()
}

/// The backfill decodes each subscription's invoice and writes the plugin's
/// view of it, once.
#[tokio::test]
async fn backfill_cln_hold_from_htlc_subscriptions() {
	let mut ctx = TestContext::new_minimal("postgresd/backfill_cln_hold").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let created = Preimage::random().compute_payment_hash();
	let accepted = Preimage::random().compute_payment_hash();
	let settled = Preimage::random().compute_payment_hash();
	let canceled = Preimage::random().compute_payment_hash();
	let intra_ark = Preimage::random().compute_payment_hash();
	let failed_intra_ark = Preimage::random().compute_payment_hash();

	seed_htlc_subscription(&db, node_id, created, "created", None).await;
	seed_htlc_subscription(&db, node_id, accepted, "accepted", Some(200)).await;
	seed_htlc_subscription(&db, node_id, settled, "settled", Some(210)).await;
	seed_htlc_subscription(&db, node_id, canceled, "canceled", Some(220)).await;
	let intra_ark_sub = seed_htlc_subscription(&db, node_id, intra_ark, "htlcs-ready", Some(230)).await;
	let failed_intra_ark_sub = seed_htlc_subscription(
		&db, node_id, failed_intra_ark, "settled", Some(240),
	).await;

	// The attempt linked to the subscription is what makes it intra-Ark.
	db.write(async |t| {
		t.execute("
			INSERT INTO lightning_payment_attempt (
				lightning_node_id, amount_msat, status, payment_hash,
				lightning_htlc_subscription_id, created_at, updated_at
			) VALUES ($1, 3000, 'requested', $2, $3, NOW(), NOW())
		", &[&node_id, &intra_ark.to_string(), &intra_ark_sub]).await?;
		// An intra-Ark attempt that failed never canceled the hold invoice,
		// which went on to be paid over lightning.
		t.execute("
			INSERT INTO lightning_payment_attempt (
				lightning_node_id, amount_msat, status, payment_hash,
				lightning_htlc_subscription_id, created_at, updated_at
			) VALUES ($1, 3000, 'failed', $2, $3, NOW(), NOW())
		", &[&node_id, &failed_intra_ark.to_string(), &failed_intra_ark_sub]).await?;
		Ok(())
	}).await.unwrap();

	let inserted = backfill_cln_hold::run(&db).await.unwrap();
	assert_eq!(inserted, 6);

	let status_of = async |payment_hash: PaymentHash| {
		let holds = db.read(async |t| hold::get_holds_by_payment_hash(&**t, payment_hash).await)
			.await.unwrap();
		assert_eq!(holds.len(), 1, "one row per subscription");
		holds.into_iter().next().unwrap()
	};

	let row = status_of(created).await;
	assert_eq!(row.status, ClnHoldStatus::Unpaid);
	assert_eq!(row.lightning_node_id, node_id);
	assert_eq!(row.requested_amount_msat, 3000);
	assert_eq!(row.invoice, BOLT11_INVOICE);
	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
	assert_eq!(row.min_final_cltv_delta.to_u32() as u64, bolt11.min_final_cltv_expiry_delta());

	let row = status_of(accepted).await;
	assert_eq!(row.status, ClnHoldStatus::Accepted);
	assert_eq!(row.accepted_amount_msat, Some(3000), "the held sum is at least the invoice");
	assert_eq!(row.lowest_incoming_htlc_expiry, Some(BlockHeight::new(200)));
	assert!(row.accepted_at.is_some());

	let row = status_of(settled).await;
	assert_eq!(row.status, ClnHoldStatus::Paid);
	assert_eq!(row.paid_amount_msat, Some(3000));
	assert!(row.paid_at.is_some());

	let row = status_of(canceled).await;
	assert_eq!(row.status, ClnHoldStatus::Cancelled);
	assert!(row.cancelled_at.is_some());

	// Accepting an intra-Ark payment canceled the hold invoice on the node.
	let row = status_of(intra_ark).await;
	assert_eq!(row.status, ClnHoldStatus::Cancelled);
	assert_eq!(row.lowest_incoming_htlc_expiry, Some(BlockHeight::new(230)));

	let row = status_of(failed_intra_ark).await;
	assert_eq!(row.status, ClnHoldStatus::Paid);

	let inserted = backfill_cln_hold::run(&db).await.unwrap();
	assert_eq!(inserted, 0, "a second run finds nothing to port");
}

#[tokio::test]
async fn lightning_generated_invoice_and_htlc_subscription() {
	let mut ctx = TestContext::new_minimal("postgresd/lightning_generated_invoice").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let pubkey = PublicKey::from_str(DUMMY_PUBKEY).unwrap();
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&pubkey).await).await.unwrap();

	let bolt11 = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();

	// Store as generated (receive-side) subscription
	db.write(async |t| t.store_generated_lightning_receive(node_id, &bolt11, 3000, None, None, Some("bark")).await).await.unwrap();

	// Find the htlc subscription (should be in Created state)
	let payment_hash: ark::lightning::PaymentHash = (&bolt11).into();
	let sub = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await.unwrap().expect("subscription stored");
	assert_eq!(sub.status, LightningHtlcSubscriptionStatus::Created);

	let sub_id = sub.id;

	// Update status to Accepted
	db.write(async |t| t.store_lightning_htlc_subscription_status(
		sub_id, LightningHtlcSubscriptionStatus::Accepted, Some(BlockHeight::new(200)), None,
	).await).await.unwrap();

	let latest = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await).await.unwrap().unwrap();
	assert_eq!(latest.status, LightningHtlcSubscriptionStatus::Accepted);
	assert!(latest.accepted_at.is_some());

	// Calling Accepted again should NOT change accepted_at (idempotency)
	db.write(async |t| t.store_lightning_htlc_subscription_status(
		sub_id, LightningHtlcSubscriptionStatus::Accepted, None, None,
	).await).await.unwrap();
	let latest2 = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await).await.unwrap().unwrap();
	assert_eq!(latest.accepted_at, latest2.accepted_at, "accepted_at must not change on duplicate");

	// Insert a vtxo and attach it to the subscription (htlcs-ready transition)
	let vtxo = ServerVtxo::from(VTXO_VECTORS.board_vtxo.clone());
	db.write(async |t| t.upsert_vtxos(&[vtxo.clone()]).await).await.unwrap();

	db.write(async |t| t.update_lightning_htlc_subscription_with_htlcs(sub_id, [vtxo.id()]).await).await.unwrap();

	let latest3 = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await).await.unwrap().unwrap();
	assert_eq!(latest3.status, LightningHtlcSubscriptionStatus::HtlcsReady);

	// get_open_lightning_htlc_subscriptions should return this subscription
	// (HtlcsReady is not Settled/Canceled)
	let open = db.read(async |t| t.get_open_lightning_htlc_subscriptions(node_id).await).await.unwrap();
	assert_eq!(open.len(), 1);

	// get_htlc_subscription_by_id
	let by_id = db.read(async |t| t.get_htlc_subscription_by_id(sub_id).await).await.unwrap().unwrap();
	assert_eq!(by_id.id, sub_id);

	// The claim and the hold settler both write `Settled` for the same
	// subscription, so the second write must be a no-op.
	db.write(async |t| t.store_lightning_htlc_subscription_status(
		sub_id, LightningHtlcSubscriptionStatus::Settled, None, None,
	).await).await.unwrap();
	let settled = db.read(async |t| t.get_htlc_subscription_by_id(sub_id).await)
		.await.unwrap().unwrap();
	assert_eq!(settled.status, LightningHtlcSubscriptionStatus::Settled);

	db.write(async |t| t.store_lightning_htlc_subscription_status(
		sub_id, LightningHtlcSubscriptionStatus::Settled, None, None,
	).await).await.expect("duplicate Settled write must not error");
	let settled2 = db.read(async |t| t.get_htlc_subscription_by_id(sub_id).await)
		.await.unwrap().unwrap();
	assert_eq!(settled2.status, LightningHtlcSubscriptionStatus::Settled);
	assert_eq!(settled.updated_at, settled2.updated_at,
		"duplicate status write must not touch the row");

	// A caller that decided on a stale `Created` read must not be able to
	// move a row that has since advanced. Without the source guard this
	// would drag the settled subscription back to Accepted.
	let stale = db.write(async |t| t.store_lightning_htlc_subscription_status(
		sub_id, LightningHtlcSubscriptionStatus::Accepted, None,
		Some(LightningHtlcSubscriptionStatus::Created),
	).await).await.unwrap();
	assert!(!stale, "a guarded transition from the wrong source must not apply");
	let after = db.read(async |t| t.get_htlc_subscription_by_id(sub_id).await)
		.await.unwrap().unwrap();
	assert_eq!(after.status, LightningHtlcSubscriptionStatus::Settled,
		"the row must keep the status it had");
	assert_eq!(settled2.updated_at, after.updated_at,
		"a rejected transition must not touch the row");
}

#[tokio::test]
async fn get_created_lightning_htlc_subscriptions_after() {
	let mut ctx = TestContext::new_minimal("postgresd/created_htlc_subs_after").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let secp = Secp256k1::new();
	let node_key = SecretKey::from_slice(&[7; 32]).unwrap();
	let node_pubkey = PublicKey::from_secret_key(&secp, &node_key);
	let (node_id, _) = db.write(async |t| t.register_lightning_node(&node_pubkey).await).await.unwrap();
	let other_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[8; 32]).unwrap());
	let (other_node_id, _) = db.write(async |t| t.register_lightning_node(&other_pubkey).await).await.unwrap();

	let store_receive = async |node_id, seed: u8| -> i64 {
		let payment_hash = Preimage::from([seed; 32]).compute_payment_hash();
		let invoice = InvoiceBuilder::new(Currency::Regtest)
			.description("created subscription".into())
			.payment_hash(payment_hash.to_sha256_hash())
			.payment_secret(PaymentSecret([42; 32]))
			.duration_since_epoch(Duration::from_secs(1_700_000_000))
			.min_final_cltv_expiry_delta(144)
			.amount_milli_satoshis(1_000_000)
			.build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &node_key))
			.unwrap();
		db.write(async |t| t.store_generated_lightning_receive(
			node_id, &invoice, 1_000_000, None, None, None,
		).await).await.unwrap();
		db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
			.await.unwrap().unwrap().id
	};

	let first = store_receive(node_id, 1).await;
	let accepted = store_receive(node_id, 2).await;
	let other_node = store_receive(other_node_id, 3).await;
	let second = store_receive(node_id, 4).await;
	let third = store_receive(node_id, 5).await;

	db.write(async |t| t.store_lightning_htlc_subscription_status(
		accepted, LightningHtlcSubscriptionStatus::Accepted, Some(BlockHeight::new(200)), None,
	).await).await.unwrap();

	// Pages of two walk the Created subscriptions of the node by ascending id,
	// leaving out the accepted one and the one of the other node.
	let page = |after_id| db.read(async move |t| {
		t.get_created_lightning_htlc_subscriptions_after(node_id, after_id, 2).await
	});
	let ids = |subs: Vec<server::database::ln::LightningHtlcSubscription>| {
		subs.into_iter().map(|s| s.id).collect::<Vec<_>>()
	};
	assert_eq!(ids(page(0).await.unwrap()), vec![first, second]);
	assert_eq!(ids(page(second).await.unwrap()), vec![third]);
	assert_eq!(ids(page(third).await.unwrap()), Vec::<i64>::new());

	let others = db.read(async |t| {
		t.get_created_lightning_htlc_subscriptions_after(other_node_id, 0, 10).await
	}).await.unwrap();
	assert_eq!(ids(others), vec![other_node]);
}

#[tokio::test]
async fn get_integration_token_config() {
	let mut ctx = TestContext::new_minimal("postgresd/get_integ_token_cfg").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let integration = db.write(async |t| t.store_integration("test_integration").await).await.unwrap();

	// Not found before storing
	let cfg = db.read(async |t| t.get_integration_token_config(TokenType::SingleUseBoard, integration.id).await).await.unwrap();
	assert!(cfg.is_none(), "not yet created");

	db.write(async |t| t.store_integration_token_config(
		TokenType::SingleUseBoard,
		5,
		3600,
		integration.id,
	).await).await.unwrap();

	let cfg = db.read(async |t| t.get_integration_token_config(TokenType::SingleUseBoard, integration.id).await).await
		.unwrap().expect("config should exist");
	assert_eq!(cfg.maximum_open_tokens, 5);
	assert_eq!(cfg.active_seconds, 3600);
	assert_eq!(cfg.integration_id, integration.id);
}

#[tokio::test]
async fn wallet_changeset() {
	let mut ctx = TestContext::new_minimal("postgresd/wallet_changeset").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	// Empty aggregate changeset
	let cs = db.read(async |t| t.read_aggregate_changeset(WalletKind::Rounds).await).await.unwrap();
	assert!(cs.is_none(), "no changesets stored yet");

	// Build a minimal ChangeSet
	let cs1 = bdk_wallet::ChangeSet {
		network: Some(bitcoin::Network::Regtest),
		..Default::default()
	};

	db.write(async |t| t.store_changeset(WalletKind::Rounds, &cs1).await).await.unwrap();

	let agg = db.read(async |t| t.read_aggregate_changeset(WalletKind::Rounds).await).await.unwrap()
		.expect("should have one changeset");
	assert_eq!(agg.network, Some(bitcoin::Network::Regtest));

	// Watchman wallet is independent
	let cs_watchman = db.read(async |t| t.read_aggregate_changeset(WalletKind::Watchman).await).await.unwrap();
	assert!(cs_watchman.is_none(), "watchman has no changesets");
}

#[tokio::test]
async fn round_participation_mailbox() {
	let mut ctx = TestContext::new_minimal("postgresd/round_participation_mailbox").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_str(
		"038f47dcd43ba6d97fc9ed2e3bba09b175a45fac55f0683e8cf771e8ced4572354"
	).unwrap();

	let hash1 = sha256::Hash::hash(b"unlock-hash-1");
	let hash2 = sha256::Hash::hash(b"unlock-hash-2");

	// Empty mailbox returns nothing
	let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, 0, 10).await).await.unwrap();
	assert!(messages.is_empty());

	// Nothing to store yields no checkpoint
	let cp = db.write(async |t| t.store_round_participations_in_mailbox([]).await).await.unwrap();
	assert_eq!(cp, None);

	// Store hash1, once for each of its outputs
	let cp1 = db.write(async |t| t.store_round_participations_in_mailbox(
		[(mailbox_id, hash1), (mailbox_id, hash1), (mailbox_id, hash1)],
	).await).await.unwrap().expect("should return a checkpoint");

	// Fetch from checkpoint 0 – should return hash1
	let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, 0, 10).await).await.unwrap();
	assert_eq!(messages.len(), 1);
	assert_eq!(messages[0].checkpoint, cp1);
	let unlock_hash = match messages[0].payload {
		MailboxPayload::RoundParticipationCompleted { unlock_hash } => unlock_hash,
		ref other => panic!("expected RoundParticipationCompleted payload, got {:?}", other),
	};
	assert_eq!(unlock_hash, hash1);

	// Store hash2
	let cp2 = db.write(async |t| t.store_round_participations_in_mailbox([(mailbox_id, hash2)]).await)
		.await.unwrap().expect("should return a checkpoint");
	assert!(cp2 > cp1, "checkpoints should be monotonically increasing");

	// Fetch from cp1 – should only return hash2
	let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, cp1, 10).await).await.unwrap();
	assert_eq!(messages.len(), 1);
	assert_eq!(messages[0].checkpoint, cp2);
	let unlock_hash = match messages[0].payload {
		MailboxPayload::RoundParticipationCompleted { unlock_hash } => unlock_hash,
		ref other => panic!("expected RoundParticipationCompleted payload, got {:?}", other),
	};
	assert_eq!(unlock_hash, hash2);

	// Distinct participations stored together get a checkpoint each
	let hash3 = sha256::Hash::hash(b"unlock-hash-3");
	let hash4 = sha256::Hash::hash(b"unlock-hash-4");
	let cp4 = db.write(async |t| t.store_round_participations_in_mailbox(
		[(mailbox_id, hash3), (mailbox_id, hash4)],
	).await).await.unwrap().expect("should return a checkpoint");

	// Page through them one checkpoint at a time
	let mut cursor = cp2;
	let mut hashes = Vec::new();
	for _ in 0..2 {
		let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, cursor, 1).await)
			.await.unwrap();
		assert_eq!(messages.len(), 1);
		assert!(messages[0].checkpoint > cursor);
		cursor = messages[0].checkpoint;
		match messages[0].payload {
			MailboxPayload::RoundParticipationCompleted { unlock_hash } => hashes.push(unlock_hash),
			ref other => panic!("expected RoundParticipationCompleted payload, got {:?}", other),
		}
	}
	assert_eq!(cursor, cp4);
	hashes.sort();
	let mut expected = vec![hash3, hash4];
	expected.sort();
	assert_eq!(hashes, expected);
}

#[tokio::test]
async fn lightning_receive_notification_mailbox_duplicate() {
	let mut ctx = TestContext::new_minimal("postgresd/lightning_receive_notification_dup").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_pubkey(
		PublicKey::from_str(DUMMY_PUBKEY).unwrap()
	);
	let bolt11 = BOLT11_INVOICE.parse::<Bolt11Invoice>().unwrap();
	let payment_hash = bolt11.as_payment_hash();
	let payment_hash_str = payment_hash.to_string();

	let amount = bitcoin::Amount::from_sat(4242);

	// First insert returns a checkpoint.
	let cp1 = db.write(async |t| t.store_lightning_receive_notification(
		mailbox_id, &payment_hash_str, amount,
	).await).await.unwrap().expect("first insert should return a checkpoint");

	// Re-posting the same payment hash is ignored, not rejected.
	let dup = db.write(async |t| t.store_lightning_receive_notification(
		mailbox_id, &payment_hash_str, amount,
	).await).await.unwrap();
	assert!(dup.is_none(), "duplicate insert should return None");

	// The mailbox holds exactly one notification, carrying its own amount.
	let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, 0, 10).await).await.unwrap();
	assert_eq!(messages.len(), 1);
	assert_eq!(messages[0].checkpoint, cp1);
	match messages[0].payload {
		MailboxPayload::LightningReceive { payment_hash: ph, amount: stored } => {
			assert_eq!(ph, payment_hash);
			assert_eq!(stored, amount);
		},
		ref other => panic!("expected LightningReceive payload, got {:?}", other),
	}
}

#[tokio::test]
async fn lightning_send_finished_mailbox_notification() {
	let mut ctx = TestContext::new_minimal("postgresd/lightning_send_finished_mailbox").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let mailbox_id = MailboxIdentifier::from_pubkey(
		PublicKey::from_str(DUMMY_PUBKEY).unwrap()
	);
	let payment_hash = BOLT11_INVOICE.parse::<Bolt11Invoice>().unwrap().as_payment_hash();

	// Store a failed payment notification (no preimage, with a reason)
	let cp1 = db.write(async |t| t.store_lightning_send_finished(
		mailbox_id, payment_hash, None, Some(LightningFailureKind::FeeTooLow),
	).await).await.unwrap().expect("first insert should succeed");

	let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, 0, 10).await).await.unwrap();
	assert_eq!(messages.len(), 1);
	assert_eq!(messages[0].checkpoint, cp1);
	match &messages[0].payload {
		MailboxPayload::LightningSendFinished { payment_hash: ph, preimage, failure } => {
			assert_eq!(*ph, payment_hash);
			assert!(preimage.is_none(), "failed payment should have no preimage");
			assert_eq!(*failure, Some(LightningFailureKind::FeeTooLow),
				"the failure reason must round-trip through the INSERT + SELECT");
		},
		other => panic!("expected LightningSendFinished payload, got {:?}", other),
	}

	// Duplicate insert for the same payment hash should be a no-op
	let dup = db.write(async |t| t.store_lightning_send_finished(
		mailbox_id, payment_hash, None, Some(LightningFailureKind::FeeTooLow),
	).await).await.unwrap();
	assert!(dup.is_none(), "duplicate insert should return None");

	// Store a successful payment notification (with preimage)
	let test_preimage = Preimage::random();
	let success_hash: ark::lightning::PaymentHash = test_preimage.compute_payment_hash();
	let cp2 = db.write(async |t| t.store_lightning_send_finished(
		mailbox_id, success_hash, Some(test_preimage), None,
	).await).await.unwrap().expect("first insert should succeed");
	assert!(cp2 > cp1, "checkpoints should be monotonically increasing");

	let messages = db.read(async |t| t.get_mailbox_messages(mailbox_id, cp1, 10).await).await.unwrap();
	assert_eq!(messages.len(), 1);
	match &messages[0].payload {
		MailboxPayload::LightningSendFinished { payment_hash: ph, preimage, failure } => {
			assert_eq!(*ph, success_hash);
			assert_eq!(preimage.as_ref().map(|p| p.leak_ref()), Some(&test_preimage), "success should include preimage");
			assert!(failure.is_none(), "a success must carry no failure reason");
		},
		other => panic!("expected LightningSendFinished payload, got {:?}", other),
	}
}

/// A reorg drops the chain resolutions recorded above the fork height.
#[tokio::test]
async fn htlc_vtxo_chain_resolution_cleared_above_fork_height() {
	let mut ctx = TestContext::new_minimal("postgresd/htlc_vtxo_chain_resolution_cleared").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.arkoor_htlc_out_vtxo.clone());
	db.write(async |t| t.upsert_vtxos([vtxo.clone()]).await).await.unwrap();

	let payment_hash = Preimage::random().compute_payment_hash();
	db.write(async |t| htlc_vtxo::create_htlc_vtxos(
		t, &[(vtxo.id(), payment_hash, BlockHeight::new(100))], HtlcDirection::Incoming,
	).await).await.unwrap();

	db.write(async |t| htlc_vtxo::set_htlc_vtxo_chain_resolution(
		t, vtxo.id(), HtlcResolution::Fulfilled, BlockHeight::new(120),
	).await).await.unwrap();

	let stored = db.read(async |t| htlc_vtxo::get_htlc_vtxo(t, vtxo.id()).await).await
		.unwrap().expect("htlc vtxo present");
	assert_eq!(stored.htlc.chain_resolution, Some(HtlcResolution::Fulfilled));
	assert_eq!(stored.htlc.chain_resolution_height, Some(BlockHeight::new(120)));

	db.write(async |t| htlc_vtxo::clear_htlc_vtxo_chain_resolutions_above(t, BlockHeight::new(119)).await)
		.await.unwrap();

	let stored = db.read(async |t| htlc_vtxo::get_htlc_vtxo(t, vtxo.id()).await).await
		.unwrap().expect("htlc vtxo present");
	assert_eq!(stored.htlc.chain_resolution, None);
	assert_eq!(stored.htlc.chain_resolution_height, None);
}

/// A chain resolution recorded at the fork height itself survives the reorg.
#[tokio::test]
async fn htlc_vtxo_chain_resolution_kept_at_fork_height() {
	let mut ctx = TestContext::new_minimal("postgresd/htlc_vtxo_chain_resolution_kept").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let vtxo = ServerVtxo::from(VTXO_VECTORS.arkoor_htlc_out_vtxo.clone());
	db.write(async |t| t.upsert_vtxos([vtxo.clone()]).await).await.unwrap();

	let payment_hash = Preimage::random().compute_payment_hash();
	db.write(async |t| htlc_vtxo::create_htlc_vtxos(
		t, &[(vtxo.id(), payment_hash, BlockHeight::new(100))], HtlcDirection::Incoming,
	).await).await.unwrap();

	db.write(async |t| htlc_vtxo::set_htlc_vtxo_chain_resolution(
		t, vtxo.id(), HtlcResolution::Revoked, BlockHeight::new(120),
	).await).await.unwrap();

	db.write(async |t| htlc_vtxo::clear_htlc_vtxo_chain_resolutions_above(t, BlockHeight::new(120)).await)
		.await.unwrap();

	let stored = db.read(async |t| htlc_vtxo::get_htlc_vtxo(t, vtxo.id()).await).await
		.unwrap().expect("htlc vtxo present");
	assert_eq!(stored.htlc.chain_resolution, Some(HtlcResolution::Revoked));
	assert_eq!(stored.htlc.chain_resolution_height, Some(BlockHeight::new(120)));
}

/// A registered board is trusted once its funding tx reaches the trust depth,
/// and stops being returned once its vtxo is created. A second registration of
/// the same funding output changes nothing, and a reorg forgets the funding
/// height.
#[tokio::test]
async fn board_is_trusted_at_its_trust_depth() {
	let mut ctx = TestContext::new_minimal("postgresd/board_trusted_at_trust_depth").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let secp = Secp256k1::new();
	let user_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
	let server_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[2; 32]).unwrap());
	let ephemeral_server_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
	let expiry_height = BlockHeight::new(1_000);
	let params = UncheckedBoardParams {
		user_pubkey,
		server_pubkey,
		ephemeral_server_pubkey,
		expiry_height,
		exit_delta: BlockDelta::new(24),
		vtxo_amount: sat(100_000),
		unsigned_funding_tx: Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![],
			output: vec![bitcoin::TxOut {
				value: sat(101_000),
				script_pubkey: ark::board::funding_script_pubkey(
					user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height,
				),
			}],
		},
		funding_vout: 0,
	}.check().unwrap();
	let registration = BoardRegistration {
		params: &params,
		exit_sig: schnorr::Signature::from_slice(&[4; 64]).unwrap(),
		cosign_attestation: vec![5; 64],
		blinded_mailbox_id: BlindedMailboxIdentifier::from_pubkey(user_pubkey),
		unblinded_mailbox_id: MailboxIdentifier::from_pubkey(ephemeral_server_pubkey),
		register_attestation: BoardRegisterAttestation::from_signature(
			schnorr::Signature::from_slice(&[6; 64]).unwrap(),
		),
		trust_confirmations: 3,
	};
	let funding_txid = params.utxo().txid;

	assert!(db.write(async |t| board::insert_board(t, &registration).await).await.unwrap());
	assert!(!db.write(async |t| board::insert_board(t, &registration).await).await.unwrap());
	let without_height = db.read(async |t| board::get_boards_to_look_up(t).await)
		.await.unwrap();
	let [(id, outpoint)] = <[_; 1]>::try_from(without_height).unwrap();
	assert_eq!(outpoint, params.utxo());

	let updated = db.write(async |t| {
		board::set_board_funding_heights(t, &[funding_txid], BlockHeight::new(100)).await
	}).await.unwrap();
	assert_eq!(updated, 1);

	let to_trust = db.read(async |t| {
		board::get_boards_to_trust(t, server_pubkey, BlockHeight::new(101)).await
	}).await.unwrap();
	assert!(to_trust.is_empty());
	let to_trust = db.read(async |t| {
		board::get_boards_to_trust(t, server_pubkey, BlockHeight::new(102)).await
	}).await.unwrap();
	let [stored] = <[_; 1]>::try_from(to_trust).unwrap();
	assert_eq!(stored.id, id);
	assert_eq!(stored.funding_confirmed_height, Some(BlockHeight::new(100)));
	assert_eq!(stored.params.clone().check().unwrap().utxo(), params.utxo());
	assert_eq!(stored.exit_sig, registration.exit_sig);
	assert_eq!(stored.cosign_attestation, registration.cosign_attestation);
	assert_eq!(stored.blinded_mailbox_id, registration.blinded_mailbox_id);
	assert_eq!(stored.unblinded_mailbox_id, registration.unblinded_mailbox_id);
	assert_eq!(stored.register_attestation, registration.register_attestation);

	db.write(async |t| board::clear_board_funding_heights_above(t, BlockHeight::new(99)).await)
		.await.unwrap();
	let without_height = db.read(async |t| board::get_boards_to_look_up(t).await)
		.await.unwrap();
	assert_eq!(without_height.len(), 1);

	db.write(async |t| board::record_board_funding_lookup(t, id, Some(BlockHeight::new(100))).await)
		.await.unwrap();
	assert!(db.write(async |t| board::mark_board_vtxo_created(t, id).await).await.unwrap());
	let to_trust = db.read(async |t| {
		board::get_boards_to_trust(t, server_pubkey, BlockHeight::new(102)).await
	}).await.unwrap();
	assert!(to_trust.is_empty());
}

/// A board isn't trusted once it expired, nor once its funding was spent.
#[tokio::test]
async fn expired_or_spent_board_is_not_trusted() {
	let mut ctx = TestContext::new_minimal("postgresd/expired_or_spent_board").await;
	ctx.init_central_postgres().await;
	let postgres_cfg = ctx.new_postgres(&ctx.test_name).await;

	Db::create(&postgres_cfg).await.expect("Database created");
	let db = Db::connect(&postgres_cfg).await.expect("Connected to database");

	let secp = Secp256k1::new();
	let user_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
	let server_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[2; 32]).unwrap());
	let ephemeral_server_pubkey = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
	let expiry_height = BlockHeight::new(1_000);
	let params = UncheckedBoardParams {
		user_pubkey,
		server_pubkey,
		ephemeral_server_pubkey,
		expiry_height,
		exit_delta: BlockDelta::new(24),
		vtxo_amount: sat(100_000),
		unsigned_funding_tx: Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![],
			output: vec![bitcoin::TxOut {
				value: sat(101_000),
				script_pubkey: ark::board::funding_script_pubkey(
					user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height,
				),
			}],
		},
		funding_vout: 0,
	}.check().unwrap();
	let registration = BoardRegistration {
		params: &params,
		exit_sig: schnorr::Signature::from_slice(&[4; 64]).unwrap(),
		cosign_attestation: vec![5; 64],
		blinded_mailbox_id: BlindedMailboxIdentifier::from_pubkey(user_pubkey),
		unblinded_mailbox_id: MailboxIdentifier::from_pubkey(ephemeral_server_pubkey),
		register_attestation: BoardRegisterAttestation::from_signature(
			schnorr::Signature::from_slice(&[6; 64]).unwrap(),
		),
		trust_confirmations: 3,
	};
	db.write(async |t| board::insert_board(t, &registration).await).await.unwrap();
	db.write(async |t| {
		board::set_board_funding_heights(t, &[params.utxo().txid], BlockHeight::new(100)).await
	}).await.unwrap();

	let to_trust = db.read(async |t| {
		board::get_boards_to_trust(t, server_pubkey, expiry_height).await
	}).await.unwrap();
	assert!(to_trust.is_empty());

	let [(id, _)] = <[_; 1]>::try_from(db.read(async |t| {
		board::get_boards_to_trust(t, server_pubkey, BlockHeight::new(500)).await
			.map(|b| b.into_iter().map(|b| (b.id, ())).collect::<Vec<_>>())
	}).await.unwrap()).unwrap();
	db.write(async |t| board::mark_board_funding_spent(t, id).await).await.unwrap();
	let to_trust = db.read(async |t| {
		board::get_boards_to_trust(t, server_pubkey, BlockHeight::new(500)).await
	}).await.unwrap();
	assert!(to_trust.is_empty());
}

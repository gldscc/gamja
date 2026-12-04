//! Binary wire encoders/decoders for `AttributeValue`, `Item`, `TableKey`, `TableSchema`, and `PartitionDirectorySnapshot`.

use super::{Reader, Writer};
use crate::shared_ids::ReplicaGroupId;
use crate::table::{
    item::{
        AttributeValue, Item, KeyScalar, MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN, MAX_ITEM_BYTES,
        MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS, MAX_SPARSE_TERMS, TableKey, validate_item,
        validate_multi_vector, validate_sparse_vector,
    },
    partition::{PartitionDirectorySnapshot, PartitionId, PartitionRange},
    schema::{
        AttributeType, DistanceMetric, GlobalSecondaryIndex, KeyAttribute, KeySchema,
        LocalSecondaryIndex, MAX_BOUNDARY_BYTES, MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE,
        MAX_MULTIVEC_IDX, MAX_PARTITIONS_PER_TABLE, MAX_PAYLOAD_IDX, MAX_PROJECTION_ATTRS,
        MAX_SPARSE_IDX, MAX_VECTOR_DIMENSION, MAX_VECTOR_IDX, MultiVectorIndexSpec,
        PayloadFieldType, PayloadIndexSpec, Projection, ProvisionedThroughput, QuantizationKind,
        SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableId, TableSchema, TtlSpec,
        VectorIndexSpec,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl Writer<'_> {
    pub(crate) fn write_map_entries(
        &mut self,
        map: &BTreeMap<String, AttributeValue>,
        depth: usize,
    ) -> Result<()> {
        self.u32(u32::try_from(map.len()).map_err(|_| Error::InvalidArgument("map len".into()))?);
        for (k, v) in map {
            self.str(k)?;
            self.write_attr(v, depth + 1)?;
        }
        Ok(())
    }

    pub(crate) fn write_attr(&mut self, val: &AttributeValue, depth: usize) -> Result<()> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::InvalidArgument(
                "attribute nesting exceeds 32".into(),
            ));
        }
        match val {
            AttributeValue::S(s) => {
                self.u8(0);
                self.str(s)?;
            }
            AttributeValue::N(n) => {
                self.u8(1);
                self.str(n)?;
            }
            AttributeValue::B(b) => {
                self.u8(2);
                self.bytes(b)?;
            }
            AttributeValue::Bool(b) => {
                self.u8(3);
                self.bool(*b);
            }
            AttributeValue::Null => self.u8(4),
            AttributeValue::L(items) => {
                self.u8(5);
                self.vec(items, |w, e| w.write_attr(e, depth + 1))?;
            }
            AttributeValue::M(map) => {
                self.u8(6);
                self.write_map_entries(map, depth)?;
            }
            AttributeValue::Ss(set) => {
                self.u8(7);
                self.vec(set, |w, s| w.str(s))?;
            }
            AttributeValue::Ns(set) => {
                self.u8(8);
                self.vec(set, |w, s| w.str(s))?;
            }
            AttributeValue::Bs(set) => {
                self.u8(9);
                self.vec(set, |w, b| w.bytes(b))?;
            }
            AttributeValue::V(vec) => {
                self.u8(10);
                self.vec(vec, |w, &f| w.f32(f))?;
            }
            AttributeValue::SparseVector(terms) => {
                self.u8(11);
                self.vec(terms, |w, &(id, weight)| {
                    w.u32(id);
                    w.f32(weight)
                })?;
            }
            AttributeValue::MultiVector(tokens) => {
                self.u8(12);
                self.vec(tokens, |w, tok| w.vec(tok, |w, &f| w.f32(f)))?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_item(&mut self, item: &Item) -> Result<()> {
        validate_item(item)?;
        self.len_u32(item.len(), "table item attributes")?;
        for (k, v) in item {
            self.str(k)?;
            self.write_attr(v, 0)?;
        }
        Ok(())
    }

    pub(crate) fn write_scalar(&mut self, s: &KeyScalar) -> Result<()> {
        match s {
            KeyScalar::String(v) => {
                self.u8(0);
                self.str(v)?;
            }
            KeyScalar::Number(v) => {
                self.u8(1);
                self.str(v)?;
            }
            KeyScalar::Binary(v) => {
                self.u8(2);
                self.bytes(v)?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_key(&mut self, k: &TableKey) -> Result<()> {
        self.write_scalar(&k.pk)?;
        self.opt(k.sk.as_ref(), Self::write_scalar)
    }

    fn write_key_attr(&mut self, k: &KeyAttribute) -> Result<()> {
        self.str(&k.name)?;
        self.u8(match k.kind {
            AttributeType::String => 0,
            AttributeType::Number => 1,
            AttributeType::Binary => 2,
        });
        Ok(())
    }

    fn write_key_schema(&mut self, ks: &KeySchema) -> Result<()> {
        self.write_key_attr(&ks.partition_key)?;
        self.opt(ks.sort_key.as_ref(), Self::write_key_attr)
    }

    fn write_projection(&mut self, p: &Projection) -> Result<()> {
        match p {
            Projection::All => self.u8(0),
            Projection::KeysOnly => self.u8(1),
            Projection::Include(attrs) => {
                self.u8(2);
                self.vec(attrs, |w, a| w.str(a))?;
            }
        }
        Ok(())
    }

    fn write_distance_metric(&mut self, metric: DistanceMetric) {
        self.u8(match metric {
            DistanceMetric::Cosine => 0,
            DistanceMetric::Dot => 1,
            DistanceMetric::L2 => 2,
        });
    }

    fn write_quantization(&mut self, q: QuantizationKind) {
        self.u8(match q {
            QuantizationKind::Float32 => 0,
            QuantizationKind::Float16 => 1,
            QuantizationKind::Int8Scalar => 2,
            QuantizationKind::RaBitQ4 => 3,
        });
    }

    pub(crate) fn write_schema(&mut self, s: &TableSchema) -> Result<()> {
        self.u64(s.id.0);
        self.str(&s.name)?;
        self.write_key_schema(&s.key_schema)?;
        self.vec(&s.lsis, |w, lsi| {
            w.str(&lsi.name)?;
            w.write_key_attr(&lsi.sort_key)?;
            w.write_projection(&lsi.projection)
        })?;
        self.vec(&s.gsis, |w, gsi| {
            w.str(&gsi.name)?;
            w.write_key_schema(&gsi.key_schema)?;
            w.write_projection(&gsi.projection)
        })?;
        self.vec(&s.vector_indexes, |w, vi| {
            w.str(&vi.name)?;
            w.str(&vi.vector_attr)?;
            w.u16(vi.dimension);
            w.write_distance_metric(vi.metric);
            w.write_quantization(vi.quantization);
            w.u16(vi.nlist);
            Ok(())
        })?;
        self.vec(&s.sparse_indexes, |w, si| {
            w.str(&si.name)?;
            w.str(&si.attribute)?;
            match si.metric {
                SparseMetric::Bm25 {
                    k1_millis,
                    b_millis,
                } => {
                    w.u8(0);
                    w.u16(k1_millis);
                    w.u16(b_millis);
                }
                SparseMetric::DotProduct => w.u8(1),
            }
            w.u8(match si.tokenizer {
                SparseTokenizerMode::UnicodeWordCjk2Gram => 0,
                SparseTokenizerMode::PreTokenizedSparse => 1,
            });
            Ok(())
        })?;
        self.vec(&s.payload_indexes, |w, pi| {
            w.str(&pi.name)?;
            w.str(&pi.attribute)?;
            w.u8(match pi.field_type {
                PayloadFieldType::Keyword => 0,
                PayloadFieldType::Numeric => 1,
                PayloadFieldType::Bool => 2,
                PayloadFieldType::TagSet => 3,
            });
            Ok(())
        })?;
        self.vec(&s.multi_vector_indexes, |w, mvi| {
            w.str(&mvi.name)?;
            w.str(&mvi.attribute)?;
            w.u16(mvi.dimensions);
            w.write_distance_metric(mvi.metric);
            w.write_quantization(mvi.compression);
            Ok(())
        })?;
        self.opt(s.ttl.as_ref(), |w, ttl| {
            w.str(&ttl.attr_name)?;
            w.bool(ttl.enabled);
            Ok(())
        })?;
        self.u64(s.throughput.read_capacity_units);
        self.u64(s.throughput.write_capacity_units);
        self.u64(s.created_at_ms);
        Ok(())
    }

    pub(crate) fn write_partition(&mut self, p: &PartitionRange) -> Result<()> {
        self.u64(p.id.0);
        self.u64(p.table_id.0);
        self.bytes(&p.start_key)?;
        self.opt(p.end_key.as_deref(), |w, end| w.bytes(end))?;
        self.buf.extend_from_slice(&p.group_id.0);
        self.u64(p.epoch);
        Ok(())
    }

    pub(crate) fn write_directory(&mut self, d: &PartitionDirectorySnapshot) -> Result<()> {
        self.u64(d.table_id.0);
        self.u64(d.epoch);
        self.vec(&d.partitions, Self::write_partition)
    }
}

impl<'a> Reader<'a> {
    pub(crate) fn read_attr(&mut self, depth: usize) -> Result<AttributeValue> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::corruption("attribute value depth exceeds 32"));
        }
        match self.u8()? {
            0 => Ok(AttributeValue::S(self.str(MAX_ITEM_BYTES)?)),
            1 => Ok(AttributeValue::N(self.str(128)?)),
            2 => Ok(AttributeValue::B(self.bytes(MAX_ITEM_BYTES)?)),
            3 => Ok(AttributeValue::Bool(self.bool()?)),
            4 => Ok(AttributeValue::Null),
            5 => Ok(AttributeValue::L(
                self.vec(MAX_COLLECTION_LEN, |r| r.read_attr(depth + 1))?,
            )),
            6 => {
                let len = self.u32()? as usize;
                if len > MAX_COLLECTION_LEN || len > self.buf.len() {
                    return Err(Error::corruption("map count exceeds bound"));
                }
                let mut map = BTreeMap::new();
                for _ in 0..len {
                    let k = self.str(4096)?;
                    let v = self.read_attr(depth + 1)?;
                    if map.insert(k, v).is_some() {
                        return Err(Error::corruption("duplicate map key"));
                    }
                }
                Ok(AttributeValue::M(map))
            }
            7 => Ok(AttributeValue::Ss(
                self.vec(MAX_COLLECTION_LEN, |r| r.str(MAX_ITEM_BYTES))?,
            )),
            8 => Ok(AttributeValue::Ns(
                self.vec(MAX_COLLECTION_LEN, |r| r.str(128))?,
            )),
            9 => Ok(AttributeValue::Bs(
                self.vec(MAX_COLLECTION_LEN, |r| r.bytes(MAX_ITEM_BYTES))?,
            )),
            10 => Ok(AttributeValue::V(
                self.vec(MAX_VECTOR_DIMENSION as usize, Self::f32)?,
            )),
            11 => {
                let terms = self.vec(MAX_SPARSE_TERMS, |r| Ok((r.u32()?, r.f32()?)))?;
                validate_sparse_vector(&terms)?;
                Ok(AttributeValue::SparseVector(terms))
            }
            12 => {
                let tokens = self.vec(MAX_MULTI_VECTOR_TOKENS, |r| {
                    r.vec(MAX_MULTI_VECTOR_DIM, Self::f32)
                })?;
                validate_multi_vector(&tokens)?;
                Ok(AttributeValue::MultiVector(tokens))
            }
            _ => Err(Error::corruption("unknown attribute value tag")),
        }
    }

    pub(crate) fn read_item(&mut self) -> Result<Item> {
        let len = self.u32()? as usize;
        if len > MAX_COLLECTION_LEN || len > self.buf.len() {
            return Err(Error::corruption("item attribute count exceeds bound"));
        }
        let mut item = BTreeMap::new();
        for _ in 0..len {
            let k = self.str(4096)?;
            let v = self.read_attr(0)?;
            if item.insert(k, v).is_some() {
                return Err(Error::corruption("duplicate attribute in item"));
            }
        }
        validate_item(&item)?;
        Ok(item)
    }

    pub(crate) fn read_scalar(&mut self) -> Result<KeyScalar> {
        let scalar = match self.u8()? {
            0 => KeyScalar::String(self.str(MAX_BOUNDARY_BYTES)?),
            1 => KeyScalar::Number(self.str(128)?),
            2 => KeyScalar::Binary(self.bytes(MAX_BOUNDARY_BYTES)?),
            _ => return Err(Error::corruption("unknown key scalar tag")),
        };
        scalar.validate()?;
        Ok(scalar)
    }

    pub(crate) fn read_key(&mut self) -> Result<TableKey> {
        let pk = self.read_scalar()?;
        let sk = self.opt(Self::read_scalar)?;
        let key = TableKey { pk, sk };
        key.validate()?;
        Ok(key)
    }

    fn read_key_attr(&mut self) -> Result<KeyAttribute> {
        let name = self.str(255)?;
        let kind = match self.u8()? {
            0 => AttributeType::String,
            1 => AttributeType::Number,
            2 => AttributeType::Binary,
            _ => return Err(Error::corruption("unknown attribute type tag")),
        };
        Ok(KeyAttribute { name, kind })
    }

    fn read_key_schema(&mut self) -> Result<KeySchema> {
        Ok(KeySchema {
            partition_key: self.read_key_attr()?,
            sort_key: self.opt(Self::read_key_attr)?,
        })
    }

    fn read_projection(&mut self) -> Result<Projection> {
        match self.u8()? {
            0 => Ok(Projection::All),
            1 => Ok(Projection::KeysOnly),
            2 => Ok(Projection::Include(
                self.vec(MAX_PROJECTION_ATTRS, |r| r.str(255))?,
            )),
            _ => Err(Error::corruption("unknown projection tag")),
        }
    }

    fn read_distance_metric(&mut self) -> Result<DistanceMetric> {
        match self.u8()? {
            0 => Ok(DistanceMetric::Cosine),
            1 => Ok(DistanceMetric::Dot),
            2 => Ok(DistanceMetric::L2),
            _ => Err(Error::corruption("unknown distance metric tag")),
        }
    }

    fn read_quantization(&mut self) -> Result<QuantizationKind> {
        match self.u8()? {
            0 => Ok(QuantizationKind::Float32),
            1 => Ok(QuantizationKind::Float16),
            2 => Ok(QuantizationKind::Int8Scalar),
            3 => Ok(QuantizationKind::RaBitQ4),
            _ => Err(Error::corruption("unknown quantization tag")),
        }
    }

    pub(crate) fn read_schema(&mut self) -> Result<TableSchema> {
        Ok(TableSchema {
            id: TableId(self.u64()?),
            name: self.str(255)?,
            key_schema: self.read_key_schema()?,
            lsis: self.vec(MAX_LSIS_PER_TABLE, |r| {
                Ok(LocalSecondaryIndex {
                    name: r.str(255)?,
                    sort_key: r.read_key_attr()?,
                    projection: r.read_projection()?,
                })
            })?,
            gsis: self.vec(MAX_GSIS_PER_TABLE, |r| {
                Ok(GlobalSecondaryIndex {
                    name: r.str(255)?,
                    key_schema: r.read_key_schema()?,
                    projection: r.read_projection()?,
                })
            })?,
            vector_indexes: self.vec(MAX_VECTOR_IDX, |r| {
                let (name, vector_attr, dimension) = (r.str(255)?, r.str(255)?, r.u16()?);
                let metric = r.read_distance_metric()?;
                let quantization = r.read_quantization()?;
                Ok(VectorIndexSpec {
                    name,
                    vector_attr,
                    dimension,
                    metric,
                    quantization,
                    nlist: r.u16()?,
                })
            })?,
            sparse_indexes: self.vec(MAX_SPARSE_IDX, |r| {
                let (name, attribute) = (r.str(255)?, r.str(255)?);
                let metric = match r.u8()? {
                    0 => SparseMetric::Bm25 {
                        k1_millis: r.u16()?,
                        b_millis: r.u16()?,
                    },
                    1 => SparseMetric::DotProduct,
                    _ => return Err(Error::corruption("unknown sparse metric tag")),
                };
                let tokenizer = match r.u8()? {
                    0 => SparseTokenizerMode::UnicodeWordCjk2Gram,
                    1 => SparseTokenizerMode::PreTokenizedSparse,
                    _ => return Err(Error::corruption("unknown sparse tokenizer mode tag")),
                };
                Ok(SparseIndexSpec {
                    name,
                    attribute,
                    metric,
                    tokenizer,
                })
            })?,
            payload_indexes: self.vec(MAX_PAYLOAD_IDX, |r| {
                let (name, attribute) = (r.str(255)?, r.str(255)?);
                let field_type = match r.u8()? {
                    0 => PayloadFieldType::Keyword,
                    1 => PayloadFieldType::Numeric,
                    2 => PayloadFieldType::Bool,
                    3 => PayloadFieldType::TagSet,
                    _ => return Err(Error::corruption("unknown payload field type tag")),
                };
                Ok(PayloadIndexSpec {
                    name,
                    attribute,
                    field_type,
                })
            })?,
            multi_vector_indexes: self.vec(MAX_MULTIVEC_IDX, |r| {
                Ok(MultiVectorIndexSpec {
                    name: r.str(255)?,
                    attribute: r.str(255)?,
                    dimensions: r.u16()?,
                    metric: r.read_distance_metric()?,
                    compression: r.read_quantization()?,
                })
            })?,
            ttl: self.opt(|r| {
                Ok(TtlSpec {
                    attr_name: r.str(255)?,
                    enabled: r.bool()?,
                })
            })?,
            throughput: ProvisionedThroughput {
                read_capacity_units: self.u64()?,
                write_capacity_units: self.u64()?,
            },
            created_at_ms: self.u64()?,
        })
    }

    pub(crate) fn read_partition(&mut self) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(self.u64()?),
            table_id: TableId(self.u64()?),
            start_key: self.bytes(MAX_BOUNDARY_BYTES)?,
            end_key: self.opt(|r| r.bytes(MAX_BOUNDARY_BYTES))?,
            group_id: ReplicaGroupId(self.take()?),
            epoch: self.u64()?,
        })
    }

    pub(crate) fn read_directory(&mut self) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id: TableId(self.u64()?),
            epoch: self.u64()?,
            partitions: self.vec(MAX_PARTITIONS_PER_TABLE, Self::read_partition)?,
        })
    }
}

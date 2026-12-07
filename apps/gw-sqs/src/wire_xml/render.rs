//! Legacy `2012-11-05` AWS SQS XML response builder.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{BatchResultErrorEntry, SqsMessage, SqsMessageAttributeValue, SqsRpcResponse};
use model::encoding::xml_escape;
use std::fmt::Write;

const SQS_XMLNS: &str = "http://queue.amazonaws.com/doc/2012-11-05/";

fn wrap_response(op: &str, result_xml: &str, req_id: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<{op}Response xmlns=\"{SQS_XMLNS}\">\
{result_xml}\
<ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
</{op}Response>",
        xml_escape(req_id)
    )
    .into_bytes()
}

fn tag(name: &str, value: &str) -> String {
    format!("<{name}>{}</{name}>", xml_escape(value))
}

fn push_msg_attrs(out: &mut String, name: &str, value: &SqsMessageAttributeValue) {
    let _ = write!(
        out,
        "<MessageAttribute><Name>{}</Name><Value>",
        xml_escape(name)
    );
    out.push_str(&tag("DataType", &value.data_type));
    if let Some(ref s) = value.string_value {
        out.push_str(&tag("StringValue", s));
    }
    if let Some(ref b) = value.binary_value {
        out.push_str(&tag("BinaryValue", &B64.encode(b)));
    }
    out.push_str("</Value></MessageAttribute>");
}

fn push_batch_errors(out: &mut String, failed: &[BatchResultErrorEntry]) {
    for f in failed {
        out.push_str("<BatchResultErrorEntry>");
        out.push_str(&tag("Id", &f.id));
        out.push_str(&tag("SenderFault", &f.sender_fault.to_string()));
        out.push_str(&tag("Code", &f.code));
        out.push_str(&tag("Message", &f.message));
        out.push_str("</BatchResultErrorEntry>");
    }
}

fn encode_message_xml(m: &SqsMessage) -> String {
    let mut out = String::from("<Message>");
    out.push_str(&tag("MessageId", &m.message_id));
    out.push_str(&tag("ReceiptHandle", &m.receipt_handle));
    out.push_str(&tag("MD5OfBody", &m.md5_of_body));
    out.push_str(&tag("Body", &m.body));
    for (k, v) in &m.attributes {
        out.push_str("<Attribute>");
        out.push_str(&tag("Name", k));
        out.push_str(&tag("Value", v));
        out.push_str("</Attribute>");
    }
    if let Some(ref md5) = m.md5_of_message_attributes {
        out.push_str(&tag("MD5OfMessageAttributes", md5));
    }
    for (k, v) in &m.message_attributes {
        push_msg_attrs(&mut out, k, v);
    }
    out.push_str("</Message>");
    out
}

/// Encode [`SqsRpcResponse`] into an AWS `2012-11-05` Query XML response document.
pub fn encode_xml_response(op: &str, resp: &SqsRpcResponse, req_id: &str) -> Vec<u8> {
    let mut inner = String::new();
    match resp {
        SqsRpcResponse::Ack => return wrap_response(op, "", req_id),
        SqsRpcResponse::CreateQueue(r) => {
            inner.push_str("<CreateQueueResult>");
            inner.push_str(&tag("QueueUrl", &r.queue_url));
            inner.push_str("</CreateQueueResult>");
        }
        SqsRpcResponse::GetQueueUrl(r) => {
            inner.push_str("<GetQueueUrlResult>");
            inner.push_str(&tag("QueueUrl", &r.queue_url));
            inner.push_str("</GetQueueUrlResult>");
        }
        SqsRpcResponse::GetQueueAttributes(r) => {
            inner.push_str("<GetQueueAttributesResult>");
            for (k, v) in &r.attributes {
                inner.push_str("<Attribute>");
                inner.push_str(&tag("Name", k));
                inner.push_str(&tag("Value", v));
                inner.push_str("</Attribute>");
            }
            inner.push_str("</GetQueueAttributesResult>");
        }
        SqsRpcResponse::ListQueues(r) => {
            inner.push_str("<ListQueuesResult>");
            for u in &r.queue_urls {
                inner.push_str(&tag("QueueUrl", u));
            }
            if let Some(ref t) = r.next_token {
                inner.push_str(&tag("NextToken", t));
            }
            inner.push_str("</ListQueuesResult>");
        }
        SqsRpcResponse::SendMessage(r) => {
            inner.push_str("<SendMessageResult>");
            inner.push_str(&tag("MessageId", &r.message_id));
            inner.push_str(&tag("MD5OfMessageBody", &r.md5_of_message_body));
            if let Some(ref a) = r.md5_of_message_attributes {
                inner.push_str(&tag("MD5OfMessageAttributes", a));
            }
            if let Some(ref s) = r.md5_of_message_system_attributes {
                inner.push_str(&tag("MD5OfMessageSystemAttributes", s));
            }
            if let Some(ref seq) = r.sequence_number {
                inner.push_str(&tag("SequenceNumber", seq));
            }
            inner.push_str("</SendMessageResult>");
        }
        SqsRpcResponse::SendMessageBatch(r) => {
            inner.push_str("<SendMessageBatchResult>");
            for e in &r.successful {
                inner.push_str("<SendMessageBatchResultEntry>");
                inner.push_str(&tag("Id", &e.id));
                inner.push_str(&tag("MessageId", &e.message_id));
                inner.push_str(&tag("MD5OfMessageBody", &e.md5_of_message_body));
                if let Some(ref a) = e.md5_of_message_attributes {
                    inner.push_str(&tag("MD5OfMessageAttributes", a));
                }
                if let Some(ref seq) = e.sequence_number {
                    inner.push_str(&tag("SequenceNumber", seq));
                }
                inner.push_str("</SendMessageBatchResultEntry>");
            }
            push_batch_errors(&mut inner, &r.failed);
            inner.push_str("</SendMessageBatchResult>");
        }
        SqsRpcResponse::ReceiveMessage(r) => {
            inner.push_str("<ReceiveMessageResult>");
            for m in &r.messages {
                inner.push_str(&encode_message_xml(m));
            }
            inner.push_str("</ReceiveMessageResult>");
        }
        SqsRpcResponse::DeleteMessageBatch(r) => {
            inner.push_str("<DeleteMessageBatchResult>");
            for e in &r.successful {
                inner.push_str("<DeleteMessageBatchResultEntry>");
                inner.push_str(&tag("Id", &e.id));
                inner.push_str("</DeleteMessageBatchResultEntry>");
            }
            push_batch_errors(&mut inner, &r.failed);
            inner.push_str("</DeleteMessageBatchResult>");
        }
        SqsRpcResponse::ChangeMessageVisibilityBatch(r) => {
            inner.push_str("<ChangeMessageVisibilityBatchResult>");
            for e in &r.successful {
                inner.push_str("<ChangeMessageVisibilityBatchResultEntry>");
                inner.push_str(&tag("Id", &e.id));
                inner.push_str("</ChangeMessageVisibilityBatchResultEntry>");
            }
            push_batch_errors(&mut inner, &r.failed);
            inner.push_str("</ChangeMessageVisibilityBatchResult>");
        }
        SqsRpcResponse::ListQueueTags(r) => {
            inner.push_str("<ListQueueTagsResult>");
            for (k, v) in &r.tags {
                inner.push_str("<Tag>");
                inner.push_str(&tag("Key", k));
                inner.push_str(&tag("Value", v));
                inner.push_str("</Tag>");
            }
            inner.push_str("</ListQueueTagsResult>");
        }
        SqsRpcResponse::ListDeadLetterSourceQueues(r) => {
            inner.push_str("<ListDeadLetterSourceQueuesResult>");
            for u in &r.queue_urls {
                inner.push_str(&tag("QueueUrl", u));
            }
            if let Some(ref t) = r.next_token {
                inner.push_str(&tag("NextToken", t));
            }
            inner.push_str("</ListDeadLetterSourceQueuesResult>");
        }
        SqsRpcResponse::StartMessageMoveTask(r) => {
            inner.push_str("<StartMessageMoveTaskResult>");
            inner.push_str(&tag("TaskHandle", &r.task_handle));
            inner.push_str("</StartMessageMoveTaskResult>");
        }
        SqsRpcResponse::CancelMessageMoveTask(r) => {
            inner.push_str("<CancelMessageMoveTaskResult>");
            inner.push_str(&tag(
                "ApproximateNumberOfMessagesMoved",
                &r.approximate_number_of_messages_moved.to_string(),
            ));
            inner.push_str("</CancelMessageMoveTaskResult>");
        }
        SqsRpcResponse::ListMessageMoveTasks(r) => {
            inner.push_str("<ListMessageMoveTasksResult>");
            for t in &r.results {
                inner.push_str("<ListMessageMoveTasksResultEntry>");
                if let Some(ref h) = t.task_handle {
                    inner.push_str(&tag("TaskHandle", h));
                }
                inner.push_str(&tag("Status", &t.status));
                inner.push_str(&tag("SourceArn", &t.source_arn));
                if let Some(ref d) = t.destination_arn {
                    inner.push_str(&tag("DestinationArn", d));
                }
                inner.push_str(&tag(
                    "ApproximateNumberOfMessagesMoved",
                    &t.approximate_number_of_messages_moved.to_string(),
                ));
                inner.push_str(&tag("StartedTimestamp", &t.started_timestamp.to_string()));
                inner.push_str("</ListMessageMoveTasksResultEntry>");
            }
            inner.push_str("</ListMessageMoveTasksResult>");
        }
        SqsRpcResponse::GetQueueAuthzInfo(_) | SqsRpcResponse::SqsErr(_) => {}
    }
    wrap_response(op, &inner, req_id)
}

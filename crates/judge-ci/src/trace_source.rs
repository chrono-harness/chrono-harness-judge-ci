//! A new diagnostics process needs the metadata of each call site it actually receives.
//! A project replay may use cached metadata without another register_callsite callback.
#[cfg(not(verus_keep_ghost))]
use std::{collections::HashSet, sync::Mutex};
#[cfg(not(verus_keep_ghost))]
use tracing::{
    Event, Metadata, Subscriber,
    span::{Attributes, Id, Record},
    subscriber::Interest,
};
#[cfg(not(verus_keep_ghost))]
use tracing_tunnel::{TracingEvent, TracingEventSender};

#[cfg(not(verus_keep_ghost))]
pub(super) struct Source<F> {
    sender: TracingEventSender<F>,
    metadata: Mutex<HashSet<usize>>,
}

#[cfg(not(verus_keep_ghost))]
impl<F: Fn(TracingEvent) + 'static> Source<F> {
    // verus-boundary e61a1b1c8604c484f54cf359c68bddf97770fc99bf849cc76d852b03b0957690 Construct the tracing tunnel and its session-local synchronized metadata set.
    pub(super) fn new(send: F) -> Self {
        Self {
            sender: TracingEventSender::new(send),
            metadata: Mutex::new(HashSet::new()),
        }
    }

    // verus-boundary 7bdd22f811121cf6e653bfba90e6672aec1351668f582fb5de243892333a0016 Hold the native metadata mutex across the verified publish_metadata callback.
    fn describe(&self, metadata: &'static Metadata<'static>) {
        // Keep metadata and its first use ordered even for concurrent producers.
        let mut seen = self.metadata.lock().unwrap();
        publish_metadata(seen.insert(metadata as *const _ as usize), || {
            self.sender.register_callsite(metadata);
        });
    }
}

#[cfg(not(verus_keep_ghost))]
impl<F: Fn(TracingEvent) + 'static> Subscriber for Source<F> {
    // verus-boundary 8165ae4fd3a92f0ecbf0ae9ff2de3dc782b8f8c0d405d8ab480d327d1f1bff40 Subscribe to all native tracing callsites, including those already cached in the process.
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }
    // verus-boundary 555671bbf4fb4c86d7edf868ebcbc6b5b3d15f684f82146ec18963589979af63 Expose all enabled tracing events to this diagnostics sink.
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    // verus-boundary 8936e31c20c2a44cf1a6eba5b8f0f777f8b5e05d56f0dd87894e5760217532cc Publish metadata before forwarding native span attributes to the tracing tunnel.
    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        self.describe(attrs.metadata());
        self.sender.new_span(attrs)
    }
    // verus-boundary 0759747300b915a2175d1cc57a254a2eb739c59dd12e6c111865c56119d525f0 Forward native span fields to the tracing tunnel.
    fn record(&self, span: &Id, values: &Record<'_>) {
        self.sender.record(span, values);
    }
    // verus-boundary 80f723023d31de2d589e30ec305382a9aa952307b86760943b89a91d78154eae Forward span dependency IDs to the tracing tunnel.
    fn record_follows_from(&self, span: &Id, follows: &Id) {
        self.sender.record_follows_from(span, follows);
    }
    // verus-boundary 19fd708e91651e46ca087d3accb25d6623405ffd83a5c9a578849dfef62b5286 Describe native event metadata before forwarding the event.
    fn event(&self, event: &Event<'_>) {
        self.describe(event.metadata());
        self.sender.event(event);
    }
    // verus-boundary 2a925d63597d0fb98683809b03e0122984836b2c9535e6bdc3736e385aa4ec71 Forward entry of the current tracing span.
    fn enter(&self, span: &Id) {
        self.sender.enter(span);
    }
    // verus-boundary 728123f35715e24699518cd5e555ab70728311cc28891d332b1d7875edb7b9d0 Forward exit of the current tracing span.
    fn exit(&self, span: &Id) {
        self.sender.exit(span);
    }
    // verus-boundary 8ee2bd7eee337096b66da2349be113427382b3eea49dca1c407c61676272a8a8 Delegate span reference counting to the tracing tunnel.
    fn clone_span(&self, span: &Id) -> Id {
        self.sender.clone_span(span)
    }
    // verus-boundary 7ae194855c57e1a450efe605a154e1af60d667306bf088ffd49479c224caa7c7 Return the last-reference result supplied by the tracing tunnel.
    fn try_close(&self, span: Id) -> bool {
        self.sender.try_close(span)
    }
}

use vstd::prelude::*;
verus! {
/// FnOnce publishes at most once. The session's set insertion decides whether it is called.
pub fn publish_metadata<F: FnOnce()>(fresh: bool, publish: F) -> (sent: bool)
    requires fresh ==> publish.requires(()),
    ensures sent == fresh, sent ==> publish.ensures((),()),
{
    if fresh { publish(); }
    fresh
}
}

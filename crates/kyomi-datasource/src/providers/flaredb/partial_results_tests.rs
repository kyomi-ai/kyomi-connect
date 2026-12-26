//! An endpoint whose rows cannot be fetched fails the query.

use arrow_flight::flight_service_server::FlightServiceServer;
use arrow_flight::sql::server::FlightSqlService;
use arrow_flight::sql::{CommandStatementQuery, SqlInfo};
use arrow_flight::{FlightDescriptor, FlightEndpoint, FlightInfo};
use futures_util::StreamExt;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status};

use kyomi_connect_protocol::ArrowStreamEvent;

use super::*;

/// Answers every statement with one endpoint that has no ticket.
#[derive(Clone)]
struct NoTicket;

#[tonic::async_trait]
impl FlightSqlService for NoTicket {
    type FlightService = NoTicket;

    async fn get_flight_info_statement(
        &self,
        _query: CommandStatementQuery,
        _request: Request<FlightDescriptor>,
    ) -> Result<Response<FlightInfo>, Status> {
        Ok(Response::new(
            FlightInfo::new().with_endpoint(FlightEndpoint::new()),
        ))
    }

    async fn register_sql_info(&self, _id: i32, _result: &SqlInfo) {}
}

async fn provider() -> FlareDbProvider {
    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = incoming.local_addr().unwrap();
    let service: FlightServiceServer<NoTicket> = FlightServiceServer::new(NoTicket);
    tokio::spawn(
        Server::builder()
            .add_service(service)
            .serve_with_incoming(incoming),
    );
    let channel = Channel::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    FlareDbProvider { channel }
}

#[tokio::test]
async fn endpoint_without_a_ticket_fails() {
    let provider = provider().await;
    let result = provider
        .execute_query("SELECT 1", None, None, false, None)
        .await
        .unwrap();
    assert_eq!(result.status, crate::provider::QueryStatus::Error);

    let mut stream = provider
        .execute_query_stream_arrow("SELECT 1", None, None, false, None)
        .await
        .unwrap();
    let mut failed = false;
    while let Some(event) = stream.next().await {
        assert!(
            !matches!(event, Ok(ArrowStreamEvent::Complete { .. })),
            "the stream completed"
        );
        failed |= event.is_err();
    }
    assert!(failed);
}

#[tokio::test]
async fn listing_a_failed_query_is_an_error() {
    let listing = provider().await.list_schemas().await;
    assert!(listing.error.is_some());
}

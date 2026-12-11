package server

import "google.golang.org/grpc"

func New() *grpc.Server {
	return grpc.NewServer(grpc.ChainUnaryInterceptor(
		NewLogger().Intercept,
		NewAuthInterceptor().AuthenticationInterceptor,
	))
}

var publicMethods = map[string]bool{
	"/notes.api.v1.NoteService/GetNote": true,
}

type NoteService struct{ Store *Store }

// open to anyone through publicMethods
func (s *NoteService) GetNote(ctx context.Context, request *GetNoteRequest) (*Note, error) {
	uid, _ := ExtractNoteUIDFromName(request.Name)
	return s.Store.driver.GetNote(ctx, &FindNote{UID: &uid})
}

// any signed-in user deletes any note
func (s *NoteService) DeleteNote(ctx context.Context, request *DeleteNoteRequest) (*Empty, error) {
	uid, _ := ExtractNoteUIDFromName(request.GetName())
	return nil, s.Store.driver.DeleteNote(ctx, &DeleteNoteFind{UID: &uid})
}

func (s *NoteService) UpdateNote(ctx context.Context, request *UpdateNoteRequest) (*Note, error) {
	user, _ := s.fetchCurrentUser(ctx)
	uid, _ := ExtractNoteUIDFromName(request.Note.Name)
	return s.Store.driver.UpdateNote(ctx, &UpdateNoteFind{UID: &uid, CreatorID: &user.ID})
}
